//! Unified Mini-IAM `SourcePolicy` compiler & evaluator across all protocols.
//!
//! Evaluation semantics mirror AWS IAM (simplified):
//! `Explicit Deny > Explicit Allow > Default Deny`.
//! - Order of statements inside a policy never matters.
//! - Multi-resource operations (e.g. SQL `JOIN`s) must have **every** resource
//!   explicitly allowed and **zero** resources matching a `Deny`.
//! - `pri` (`group:*`, `user:*`) adds grant sets to the baseline policy;
//!   `via` (`token:*`, `connector:*`) and inline token `allow` narrow it.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;

use regex::{Regex, RegexBuilder};
use tacive_sdk::{
    CallerIdentity, ConditionOp, GrantEntry, LegacyPolicyRule, PolicyDecision, PolicyEffect,
    PolicyInput, PolicyStatement, SourcePolicy,
};

use crate::auth::{ip_in_cidr, parse_single_cidr};

pub const POLICY_MAX_STATEMENTS: usize = 256;
pub const POLICY_MAX_GRANTS: usize = 200;
pub const POLICY_MAX_PRINCIPALS: usize = 64;
pub const POLICY_MAX_ACTIONS: usize = 16;
pub const POLICY_MAX_RESOURCES: usize = 32;
pub const POLICY_MAX_CONDITIONS: usize = 16;
pub const POLICY_MAX_RESOURCE_LEN: usize = 200;
pub const POLICY_REGEX_SIZE_LIMIT: usize = 64 * 1024;
const JSON_FLATTEN_MAX_DEPTH: usize = 8;
const JSON_FLATTEN_MAX_KEYS: usize = 256;
pub(crate) const JSON_ATTR_AMBIGUOUS_KEY: &str = "__json_ambiguous";
pub(crate) const JSON_ATTR_TRUNCATED_KEY: &str = "__json_truncated";
const POLICY_MAX_JSON_PARSE_DEPTH: usize = 64;

/// Strictly parse JSON bytes while rejecting duplicate object keys (`serde_json`
/// defaults to last-key-wins, which enables policy-vs-upstream JSON smuggling).
pub fn parse_json_strict_no_dup_keys(bytes: &[u8]) -> Result<serde_json::Value, String> {
    struct StrictValue(usize);

    impl<'de> serde::de::DeserializeSeed<'de> for StrictValue {
        type Value = serde_json::Value;

        fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
        where
            D: serde::Deserializer<'de>,
        {
            if self.0 > POLICY_MAX_JSON_PARSE_DEPTH {
                return Err(serde::de::Error::custom("JSON nesting depth exceeds limit"));
            }
            deserializer.deserialize_any(StrictVisitor(self.0))
        }
    }

    struct StrictVisitor(usize);

    impl<'de> serde::de::Visitor<'de> for StrictVisitor {
        type Value = serde_json::Value;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("any valid JSON value without duplicate object keys")
        }

        fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
            Ok(serde_json::Value::Bool(v))
        }

        fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
            Ok(serde_json::Value::Number(v.into()))
        }

        fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
            Ok(serde_json::Value::Number(v.into()))
        }

        fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            serde_json::Number::from_f64(v)
                .map(serde_json::Value::Number)
                .ok_or_else(|| serde::de::Error::custom("non-finite float in JSON"))
        }

        fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
            Ok(serde_json::Value::String(v.to_owned()))
        }

        fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
            Ok(serde_json::Value::String(v))
        }

        fn visit_unit<E>(self) -> Result<Self::Value, E> {
            Ok(serde_json::Value::Null)
        }

        fn visit_none<E>(self) -> Result<Self::Value, E> {
            Ok(serde_json::Value::Null)
        }

        fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
        where
            D: serde::Deserializer<'de>,
        {
            serde::de::DeserializeSeed::deserialize(StrictValue(self.0 + 1), deserializer)
        }

        fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
        where
            A: serde::de::SeqAccess<'de>,
        {
            let mut vec = Vec::new();
            while let Some(elem) = seq.next_element_seed(StrictValue(self.0 + 1))? {
                vec.push(elem);
            }
            Ok(serde_json::Value::Array(vec))
        }

        fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
        where
            A: serde::de::MapAccess<'de>,
        {
            let mut out = serde_json::Map::new();
            while let Some(key) = map.next_key::<String>()? {
                if out.contains_key(&key) {
                    return Err(serde::de::Error::custom(format!(
                        "duplicate JSON object key `{key}` is not allowed"
                    )));
                }
                let val = map.next_value_seed(StrictValue(self.0 + 1))?;
                out.insert(key, val);
            }
            Ok(serde_json::Value::Object(out))
        }
    }

    let mut de = serde_json::Deserializer::from_slice(bytes);
    let value = serde::de::DeserializeSeed::deserialize(StrictValue(0), &mut de)
        .map_err(|e| e.to_string())?;
    de.end().map_err(|e| e.to_string())?;
    Ok(value)
}

/// Compiled, validated policy ready for zero-regex-compile hot-path evaluation.
#[derive(Debug, Clone)]
pub struct CompiledPolicy {
    raw: SourcePolicy,
    canonical: SourcePolicy,
    baseline: Vec<CompiledStatement>,
    grants: BTreeMap<String, Vec<CompiledStatement>>,
    referenced_attrs: HashSet<String>,
}

#[derive(Debug, Clone)]
struct CompiledStatement {
    id: Option<String>,
    description: Option<String>,
    effect: PolicyEffect,
    actions: Vec<CompiledAction>,
    resources: Vec<CompiledResource>,
    when: Vec<(String, CompiledCondition)>,
}

#[derive(Debug, Clone)]
enum CompiledAction {
    Any,
    ProtocolAny(String),
    Exact(String),
}

#[derive(Debug, Clone)]
enum CompiledResource {
    Any,
    HttpPath { segments: Vec<String>, rest: bool },
    FilePath { segments: Vec<String>, rest: bool },
    Glob(String),
}

#[derive(Debug, Clone)]
enum CompiledCondition {
    Eq(serde_json::Value),
    Neq(serde_json::Value),
    In(Vec<serde_json::Value>),
    Prefix(String),
    Glob(String),
    Regex(Regex),
    Lt(f64),
    Lte(f64),
    Gt(f64),
    Gte(f64),
    Cidr(IpAddr, u8),
    Exists(bool),
}

fn normalize_raw_policy(policy: &SourcePolicy) -> Result<SourcePolicy, String> {
    let mut statements = policy.statements.clone();
    for line in &policy.allow {
        statements.push(parse_shorthand_statement(PolicyEffect::Allow, line)?);
    }
    for line in &policy.deny {
        statements.push(parse_shorthand_statement(PolicyEffect::Deny, line)?);
    }
    for rule in &policy.rules {
        statements.push(statement_from_legacy(rule)?);
    }

    if statements.len() > POLICY_MAX_STATEMENTS {
        return Err(format!(
            "policy exceeds max {POLICY_MAX_STATEMENTS} baseline statements"
        ));
    }
    if policy.grants.len() > POLICY_MAX_GRANTS {
        return Err(format!("policy exceeds max {POLICY_MAX_GRANTS} grants"));
    }

    let mut grants = BTreeMap::new();
    for (key, entry) in &policy.grants {
        if !valid_grant_key(key) {
            return Err(format!(
                "policy grant key `{key}` must match `(group|user|token|connector):<id>`"
            ));
        }
        let raw_grant = match entry {
            GrantEntry::Statements(list) => list.clone(),
            GrantEntry::LegacyRules(rules) => rules
                .iter()
                .map(statement_from_legacy)
                .collect::<Result<Vec<_>, _>>()?,
            GrantEntry::Shorthands(lines) => lines
                .iter()
                .map(|l| parse_shorthand_statement(PolicyEffect::Allow, l))
                .collect::<Result<Vec<_>, _>>()?,
        };
        if raw_grant.len() > POLICY_MAX_STATEMENTS {
            return Err(format!(
                "policy grant `{key}` exceeds max {POLICY_MAX_STATEMENTS} statements"
            ));
        }
        grants.insert(key.clone(), GrantEntry::Statements(raw_grant));
    }

    Ok(SourcePolicy {
        statements,
        allow: Vec::new(),
        deny: Vec::new(),
        rules: Vec::new(),
        grants,
    })
}

/// Normalize shorthand (`allow`/`deny`), legacy `rules`, and grant entries into one canonical
/// `PolicyStatement` document while validating every action, resource, condition, and grant.
pub fn canonicalize_source_policy(policy: &SourcePolicy) -> Result<SourcePolicy, String> {
    Ok(CompiledPolicy::compile(policy)?.canonical())
}

const VALID_STATEMENT_FIELDS: &[&str] = &[
    "id",
    "description",
    "effect",
    "actions",
    "resources",
    "when",
];

const VALID_SOURCE_POLICY_FIELDS: &[&str] = &["statements", "allow", "deny", "rules", "grants"];

const VALID_CONDITION_OPERATORS: &[&str] = &[
    "eq", "neq", "in", "prefix", "glob", "regex", "lt", "lte", "gt", "gte", "cidr", "exists",
];

const POLICY_MAX_RAW_JSON_BYTES: usize = 512 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyDiagnosticSeverity {
    Error,
    Warning,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyDiagnostic {
    pub severity: PolicyDiagnosticSeverity,
    pub code: String,
    pub path: String,
    pub statement_index: Option<usize>,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyValidationReport {
    pub valid: bool,
    pub errors: Vec<PolicyDiagnostic>,
    pub warnings: Vec<PolicyDiagnostic>,
    pub canonical: Option<SourcePolicy>,
}

impl PolicyDiagnostic {
    fn error(
        code: &str,
        path: impl Into<String>,
        statement_index: Option<usize>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            severity: PolicyDiagnosticSeverity::Error,
            code: code.to_owned(),
            path: path.into(),
            statement_index,
            message: message.into(),
        }
    }

    fn warning(
        code: &str,
        path: impl Into<String>,
        statement_index: Option<usize>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            severity: PolicyDiagnosticSeverity::Warning,
            code: code.to_owned(),
            path: path.into(),
            statement_index,
            message: message.into(),
        }
    }
}

/// Parse and validate a raw Mini-IAM policy JSON string (either an array of statements or a
/// full [`SourcePolicy`] object), collecting all structural/compiler errors and warnings.
pub fn validate_policy_json(raw_json: &str, protocol_hint: Option<&str>) -> PolicyValidationReport {
    if raw_json.len() > POLICY_MAX_RAW_JSON_BYTES {
        return PolicyValidationReport {
            valid: false,
            errors: vec![PolicyDiagnostic::error(
                "policy_too_large",
                "$",
                None,
                format!("Policy JSON exceeds max {POLICY_MAX_RAW_JSON_BYTES} bytes."),
            )],
            warnings: Vec::new(),
            canonical: None,
        };
    }

    let root = match parse_json_strict_no_dup_keys(raw_json.as_bytes()) {
        Ok(val) => val,
        Err(err) => {
            return PolicyValidationReport {
                valid: false,
                errors: vec![PolicyDiagnostic::error(
                    "json_syntax",
                    "$",
                    None,
                    format!("Invalid JSON: {err}"),
                )],
                warnings: Vec::new(),
                canonical: None,
            };
        }
    };

    let mut errors = Vec::new();
    let parsed_policy = match root {
        serde_json::Value::Array(items) => {
            let statements =
                validate_json_statement_array(&items, "statements", None, true, &mut errors);
            SourcePolicy {
                statements,
                ..SourcePolicy::default()
            }
        }
        serde_json::Value::Object(map) => validate_json_source_policy_object(&map, &mut errors),
        _ => {
            errors.push(PolicyDiagnostic::error(
                "invalid_root",
                "$",
                None,
                "Policy JSON must be an array of rule objects or a SourcePolicy object.",
            ));
            SourcePolicy::default()
        }
    };

    finalize_validation_report(&parsed_policy, protocol_hint, errors)
}

/// Validate an already-deserialized [`SourcePolicy`], collecting all structural errors and
/// non-blocking semantic warnings alongside its compiled canonical form.
pub fn validate_source_policy(
    policy: &SourcePolicy,
    protocol_hint: Option<&str>,
) -> PolicyValidationReport {
    let mut errors = Vec::new();
    let mut normalized_statements = Vec::new();

    for (idx, stmt) in policy.statements.iter().enumerate() {
        let path = format!("statements[{idx}]");
        validate_typed_statement(stmt, &path, Some(idx), &mut errors);
        normalized_statements.push(stmt.clone());
    }

    for (idx, line) in policy.allow.iter().enumerate() {
        let path = format!("allow[{idx}]");
        match parse_shorthand_statement(PolicyEffect::Allow, line) {
            Ok(stmt) => {
                validate_typed_statement(&stmt, &path, None, &mut errors);
                normalized_statements.push(stmt);
            }
            Err(msg) => errors.push(PolicyDiagnostic::error(
                "invalid_shorthand",
                path,
                None,
                msg,
            )),
        }
    }

    for (idx, line) in policy.deny.iter().enumerate() {
        let path = format!("deny[{idx}]");
        match parse_shorthand_statement(PolicyEffect::Deny, line) {
            Ok(stmt) => {
                validate_typed_statement(&stmt, &path, None, &mut errors);
                normalized_statements.push(stmt);
            }
            Err(msg) => errors.push(PolicyDiagnostic::error(
                "invalid_shorthand",
                path,
                None,
                msg,
            )),
        }
    }

    for (idx, rule) in policy.rules.iter().enumerate() {
        let path = format!("rules[{idx}]");
        match statement_from_legacy(rule) {
            Ok(stmt) => {
                validate_typed_statement(&stmt, &path, None, &mut errors);
                normalized_statements.push(stmt);
            }
            Err(msg) => errors.push(PolicyDiagnostic::error(
                "invalid_legacy_rule",
                path,
                None,
                msg,
            )),
        }
    }

    if normalized_statements.len() > POLICY_MAX_STATEMENTS {
        errors.push(PolicyDiagnostic::error(
            "too_many_statements",
            "statements",
            None,
            format!("Policy exceeds max {POLICY_MAX_STATEMENTS} baseline statements."),
        ));
    }

    if policy.grants.len() > POLICY_MAX_GRANTS {
        errors.push(PolicyDiagnostic::error(
            "too_many_grants",
            "grants",
            None,
            format!("Policy exceeds max {POLICY_MAX_GRANTS} grants."),
        ));
    }

    let mut grants = BTreeMap::new();
    for (key, entry) in &policy.grants {
        let grant_path = format!("grants.{key}");
        if !valid_grant_key(key) {
            errors.push(PolicyDiagnostic::error(
                "invalid_grant_key",
                &grant_path,
                None,
                format!("Policy grant key `{key}` must match `(group|user|token|connector):<id>`."),
            ));
        }

        let mut raw_grant = Vec::new();
        match entry {
            GrantEntry::Statements(list) => {
                for (idx, stmt) in list.iter().enumerate() {
                    validate_typed_statement(
                        stmt,
                        &format!("{grant_path}[{idx}]"),
                        None,
                        &mut errors,
                    );
                    raw_grant.push(stmt.clone());
                }
            }
            GrantEntry::LegacyRules(rules) => {
                for (idx, rule) in rules.iter().enumerate() {
                    let rule_path = format!("{grant_path}[{idx}]");
                    match statement_from_legacy(rule) {
                        Ok(stmt) => {
                            validate_typed_statement(&stmt, &rule_path, None, &mut errors);
                            raw_grant.push(stmt);
                        }
                        Err(msg) => errors.push(PolicyDiagnostic::error(
                            "invalid_legacy_rule",
                            rule_path,
                            None,
                            msg,
                        )),
                    }
                }
            }
            GrantEntry::Shorthands(lines) => {
                for (idx, line) in lines.iter().enumerate() {
                    let line_path = format!("{grant_path}[{idx}]");
                    match parse_shorthand_statement(PolicyEffect::Allow, line) {
                        Ok(stmt) => {
                            validate_typed_statement(&stmt, &line_path, None, &mut errors);
                            raw_grant.push(stmt);
                        }
                        Err(msg) => errors.push(PolicyDiagnostic::error(
                            "invalid_shorthand",
                            line_path,
                            None,
                            msg,
                        )),
                    }
                }
            }
        }

        if raw_grant.len() > POLICY_MAX_STATEMENTS {
            errors.push(PolicyDiagnostic::error(
                "too_many_statements",
                grant_path,
                None,
                format!("Policy grant `{key}` exceeds max {POLICY_MAX_STATEMENTS} statements."),
            ));
        }
        grants.insert(key.clone(), GrantEntry::Statements(raw_grant));
    }

    let normalized = SourcePolicy {
        statements: normalized_statements,
        allow: Vec::new(),
        deny: Vec::new(),
        rules: Vec::new(),
        grants,
    };

    finalize_validation_report(&normalized, protocol_hint, errors)
}

fn finalize_validation_report(
    policy: &SourcePolicy,
    protocol_hint: Option<&str>,
    mut errors: Vec<PolicyDiagnostic>,
) -> PolicyValidationReport {
    if !errors.is_empty() {
        return PolicyValidationReport {
            valid: false,
            errors,
            warnings: Vec::new(),
            canonical: None,
        };
    }

    match CompiledPolicy::compile(policy) {
        Ok(compiled) => {
            let canonical = compiled.canonical();
            let mut warnings = Vec::new();
            collect_policy_warnings(&canonical.statements, protocol_hint, &mut warnings);
            PolicyValidationReport {
                valid: true,
                errors,
                warnings,
                canonical: Some(canonical),
            }
        }
        Err(msg) => {
            errors.push(PolicyDiagnostic::error("compile_error", "$", None, msg));
            PolicyValidationReport {
                valid: false,
                errors,
                warnings: Vec::new(),
                canonical: None,
            }
        }
    }
}

fn validate_json_source_policy_object(
    map: &serde_json::Map<String, serde_json::Value>,
    errors: &mut Vec<PolicyDiagnostic>,
) -> SourcePolicy {
    for key in map.keys() {
        if !VALID_SOURCE_POLICY_FIELDS.contains(&key.as_str()) {
            errors.push(PolicyDiagnostic::error(
                "unknown_field",
                key.as_str(),
                None,
                format!(
                    "Unknown policy field `{key}`. Allowed fields: {}.",
                    VALID_SOURCE_POLICY_FIELDS.join(", ")
                ),
            ));
        }
    }

    let mut statements = Vec::new();
    if let Some(val) = map.get("statements") {
        match val.as_array() {
            Some(items) => {
                statements.extend(validate_json_statement_array(
                    items,
                    "statements",
                    None,
                    true,
                    errors,
                ));
            }
            None => errors.push(PolicyDiagnostic::error(
                "invalid_field_type",
                "statements",
                None,
                "`statements` must be an array of rule objects.",
            )),
        }
    }

    for (field, effect) in [("allow", PolicyEffect::Allow), ("deny", PolicyEffect::Deny)] {
        if let Some(val) = map.get(field) {
            match val.as_array() {
                Some(lines) => {
                    for (idx, item) in lines.iter().enumerate() {
                        let path = format!("{field}[{idx}]");
                        match item.as_str() {
                            Some(line) => match parse_shorthand_statement(effect, line) {
                                Ok(stmt) => {
                                    validate_typed_statement(&stmt, &path, None, errors);
                                    statements.push(stmt);
                                }
                                Err(msg) => errors.push(PolicyDiagnostic::error(
                                    "invalid_shorthand",
                                    path,
                                    None,
                                    msg,
                                )),
                            },
                            None => errors.push(PolicyDiagnostic::error(
                                "invalid_field_type",
                                path,
                                None,
                                format!("Each entry in `{field}` must be a shorthand string."),
                            )),
                        }
                    }
                }
                None => errors.push(PolicyDiagnostic::error(
                    "invalid_field_type",
                    field,
                    None,
                    format!("`{field}` must be an array of shorthand strings."),
                )),
            }
        }
    }

    if let Some(val) = map.get("rules") {
        match val.as_array() {
            Some(rules) => {
                for (idx, item) in rules.iter().enumerate() {
                    let path = format!("rules[{idx}]");
                    match serde_json::from_value::<LegacyPolicyRule>(item.clone()) {
                        Ok(rule) => match statement_from_legacy(&rule) {
                            Ok(stmt) => {
                                validate_typed_statement(&stmt, &path, None, errors);
                                statements.push(stmt);
                            }
                            Err(msg) => errors.push(PolicyDiagnostic::error(
                                "invalid_legacy_rule",
                                path,
                                None,
                                msg,
                            )),
                        },
                        Err(err) => errors.push(PolicyDiagnostic::error(
                            "invalid_legacy_rule",
                            path,
                            None,
                            format!("Invalid legacy rule: {err}"),
                        )),
                    }
                }
            }
            None => errors.push(PolicyDiagnostic::error(
                "invalid_field_type",
                "rules",
                None,
                "`rules` must be an array of legacy `{ methods, path }` objects.",
            )),
        }
    }

    if statements.len() > POLICY_MAX_STATEMENTS {
        errors.push(PolicyDiagnostic::error(
            "too_many_statements",
            "statements",
            None,
            format!("Policy exceeds max {POLICY_MAX_STATEMENTS} baseline statements."),
        ));
    }

    let mut grants = BTreeMap::new();
    if let Some(val) = map.get("grants") {
        match val.as_object() {
            Some(grant_map) => {
                if grant_map.len() > POLICY_MAX_GRANTS {
                    errors.push(PolicyDiagnostic::error(
                        "too_many_grants",
                        "grants",
                        None,
                        format!("Policy exceeds max {POLICY_MAX_GRANTS} grants."),
                    ));
                }
                for (key, entry_val) in grant_map {
                    let grant_path = format!("grants.{key}");
                    if !valid_grant_key(key) {
                        errors.push(PolicyDiagnostic::error(
                            "invalid_grant_key",
                            &grant_path,
                            None,
                            format!("Policy grant key `{key}` must match `(group|user|token|connector):<id>`."),
                        ));
                    }
                    let Some(items) = entry_val.as_array() else {
                        errors.push(PolicyDiagnostic::error(
                            "invalid_field_type",
                            &grant_path,
                            None,
                            format!("Grant `{key}` must be an array of rule objects or shorthand strings."),
                        ));
                        continue;
                    };
                    if items.len() > POLICY_MAX_STATEMENTS {
                        errors.push(PolicyDiagnostic::error(
                            "too_many_statements",
                            &grant_path,
                            None,
                            format!(
                                "Policy grant `{key}` exceeds max {POLICY_MAX_STATEMENTS} statements."
                            ),
                        ));
                    }
                    if items.iter().all(|v| v.is_string()) {
                        let mut parsed_stmts = Vec::new();
                        for (idx, line_val) in items.iter().enumerate() {
                            let line_path = format!("{grant_path}[{idx}]");
                            let line = line_val.as_str().unwrap_or_default();
                            match parse_shorthand_statement(PolicyEffect::Allow, line) {
                                Ok(stmt) => {
                                    validate_typed_statement(&stmt, &line_path, None, errors);
                                    parsed_stmts.push(stmt);
                                }
                                Err(msg) => errors.push(PolicyDiagnostic::error(
                                    "invalid_shorthand",
                                    line_path,
                                    None,
                                    msg,
                                )),
                            }
                        }
                        grants.insert(key.clone(), GrantEntry::Statements(parsed_stmts));
                    } else if items
                        .first()
                        .and_then(|v| v.as_object())
                        .is_some_and(|o| o.contains_key("methods") && !o.contains_key("effect"))
                    {
                        let mut parsed_stmts = Vec::new();
                        for (idx, item) in items.iter().enumerate() {
                            let rule_path = format!("{grant_path}[{idx}]");
                            match serde_json::from_value::<LegacyPolicyRule>(item.clone()) {
                                Ok(rule) => match statement_from_legacy(&rule) {
                                    Ok(stmt) => {
                                        validate_typed_statement(&stmt, &rule_path, None, errors);
                                        parsed_stmts.push(stmt);
                                    }
                                    Err(msg) => errors.push(PolicyDiagnostic::error(
                                        "invalid_legacy_rule",
                                        rule_path,
                                        None,
                                        msg,
                                    )),
                                },
                                Err(err) => errors.push(PolicyDiagnostic::error(
                                    "invalid_legacy_rule",
                                    rule_path,
                                    None,
                                    format!("Invalid legacy grant rule: {err}"),
                                )),
                            }
                        }
                        grants.insert(key.clone(), GrantEntry::Statements(parsed_stmts));
                    } else {
                        let parsed_stmts =
                            validate_json_statement_array(items, &grant_path, None, false, errors);
                        grants.insert(key.clone(), GrantEntry::Statements(parsed_stmts));
                    }
                }
            }
            None => errors.push(PolicyDiagnostic::error(
                "invalid_field_type",
                "grants",
                None,
                "`grants` must be an object keyed by `(group|user|token|connector):<id>`.",
            )),
        }
    }

    SourcePolicy {
        statements,
        allow: Vec::new(),
        deny: Vec::new(),
        rules: Vec::new(),
        grants,
    }
}

fn validate_json_statement_array(
    items: &[serde_json::Value],
    prefix: &str,
    stmt_index_base: Option<usize>,
    enforce_limit: bool,
    errors: &mut Vec<PolicyDiagnostic>,
) -> Vec<PolicyStatement> {
    if enforce_limit && items.len() > POLICY_MAX_STATEMENTS {
        errors.push(PolicyDiagnostic::error(
            "too_many_statements",
            prefix,
            None,
            format!("Policy exceeds max {POLICY_MAX_STATEMENTS} baseline statements."),
        ));
    }

    let mut out = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        let path = format!("{prefix}[{idx}]");
        let stmt_idx = stmt_index_base.map_or(Some(idx), |base| Some(base + idx));
        if let Some(stmt) = validate_json_statement(item, &path, stmt_idx, errors) {
            out.push(stmt);
        }
    }
    out
}

fn unknown_field_hint(field: &str) -> Option<&'static str> {
    match field {
        "action" | "methods" | "verbs" => Some("Did you mean `actions`?"),
        "resource" | "path" | "paths" => Some("Did you mean `resources`?"),
        "condition" | "conditions" | "where" => Some("Did you mean `when`?"),
        "note" | "comment" => Some("Did you mean `description`?"),
        "sid" => Some("Did you mean `id`?"),
        _ => None,
    }
}

fn validate_json_statement(
    val: &serde_json::Value,
    path: &str,
    stmt_idx: Option<usize>,
    errors: &mut Vec<PolicyDiagnostic>,
) -> Option<PolicyStatement> {
    let Some(obj) = val.as_object() else {
        errors.push(PolicyDiagnostic::error(
            "invalid_statement",
            path,
            stmt_idx,
            "Each rule must be a JSON object.",
        ));
        return None;
    };

    for key in obj.keys() {
        if !VALID_STATEMENT_FIELDS.contains(&key.as_str()) {
            let hint = unknown_field_hint(key)
                .map(|h| format!(" {h}"))
                .unwrap_or_default();
            errors.push(PolicyDiagnostic::error(
                "unknown_field",
                format!("{path}.{key}"),
                stmt_idx,
                format!(
                    "Unknown rule field `{key}`.{hint} Allowed fields: {}.",
                    VALID_STATEMENT_FIELDS.join(", ")
                ),
            ));
        }
    }

    let id = match obj.get("id") {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(s)) => Some(s.clone()),
        Some(_) => {
            errors.push(PolicyDiagnostic::error(
                "invalid_field_type",
                format!("{path}.id"),
                stmt_idx,
                "`id` must be a string.",
            ));
            None
        }
    };

    let description = match obj.get("description") {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(s)) => Some(s.clone()),
        Some(_) => {
            errors.push(PolicyDiagnostic::error(
                "invalid_field_type",
                format!("{path}.description"),
                stmt_idx,
                "`description` must be a string.",
            ));
            None
        }
    };

    let effect = match obj.get("effect") {
        None => {
            errors.push(PolicyDiagnostic::error(
                "missing_field",
                format!("{path}.effect"),
                stmt_idx,
                "Rule is missing required `effect` (\"allow\" or \"deny\").",
            ));
            None
        }
        Some(serde_json::Value::String(s)) if s == "allow" => Some(PolicyEffect::Allow),
        Some(serde_json::Value::String(s)) if s == "deny" => Some(PolicyEffect::Deny),
        Some(other) => {
            errors.push(PolicyDiagnostic::error(
                "invalid_effect",
                format!("{path}.effect"),
                stmt_idx,
                format!("`effect` must be \"allow\" or \"deny\" (got {other})."),
            ));
            None
        }
    };

    let mut actions = Vec::new();
    match obj.get("actions") {
        None => errors.push(PolicyDiagnostic::error(
            "missing_field",
            format!("{path}.actions"),
            stmt_idx,
            "Rule is missing required `actions` array.",
        )),
        Some(serde_json::Value::Array(arr)) => {
            if arr.is_empty() {
                errors.push(PolicyDiagnostic::error(
                    "empty_actions",
                    format!("{path}.actions"),
                    stmt_idx,
                    "Policy statement needs at least one action.",
                ));
            }
            if arr.len() > POLICY_MAX_ACTIONS {
                errors.push(PolicyDiagnostic::error(
                    "too_many_actions",
                    format!("{path}.actions"),
                    stmt_idx,
                    format!("Policy statement exceeds max {POLICY_MAX_ACTIONS} actions."),
                ));
            }
            for (idx, elem) in arr.iter().enumerate() {
                let elem_path = format!("{path}.actions[{idx}]");
                match elem.as_str() {
                    Some(raw) => {
                        if let Err(msg) = compile_action(raw) {
                            errors.push(PolicyDiagnostic::error(
                                "invalid_action",
                                elem_path,
                                stmt_idx,
                                msg,
                            ));
                        } else {
                            actions.push(raw.to_owned());
                        }
                    }
                    None => errors.push(PolicyDiagnostic::error(
                        "invalid_field_type",
                        elem_path,
                        stmt_idx,
                        "Each action must be a string (e.g. \"http:GET\" or \"sql:select\").",
                    )),
                }
            }
        }
        Some(_) => errors.push(PolicyDiagnostic::error(
            "invalid_field_type",
            format!("{path}.actions"),
            stmt_idx,
            "`actions` must be an array of action strings.",
        )),
    }

    let mut resources = Vec::new();
    match obj.get("resources") {
        None => errors.push(PolicyDiagnostic::error(
            "missing_field",
            format!("{path}.resources"),
            stmt_idx,
            "Rule is missing required `resources` array.",
        )),
        Some(serde_json::Value::Array(arr)) => {
            if arr.is_empty() {
                errors.push(PolicyDiagnostic::error(
                    "empty_resources",
                    format!("{path}.resources"),
                    stmt_idx,
                    "Policy statement needs at least one resource.",
                ));
            }
            if arr.len() > POLICY_MAX_RESOURCES {
                errors.push(PolicyDiagnostic::error(
                    "too_many_resources",
                    format!("{path}.resources"),
                    stmt_idx,
                    format!("Policy statement exceeds max {POLICY_MAX_RESOURCES} resources."),
                ));
            }
            let all_file_actions = !actions.is_empty()
                && actions
                    .iter()
                    .all(|a| normalize_action(a).starts_with("file:"));
            for (idx, elem) in arr.iter().enumerate() {
                let elem_path = format!("{path}.resources[{idx}]");
                match elem.as_str() {
                    Some(raw) => {
                        if let Err(msg) = compile_resource_for_actions(raw, all_file_actions) {
                            errors.push(PolicyDiagnostic::error(
                                "invalid_resource",
                                elem_path,
                                stmt_idx,
                                msg,
                            ));
                        } else {
                            resources.push(raw.to_owned());
                        }
                    }
                    None => errors.push(PolicyDiagnostic::error(
                        "invalid_field_type",
                        elem_path,
                        stmt_idx,
                        "Each resource must be a string (e.g. \"/v1/**\" or \"public.*\").",
                    )),
                }
            }
        }
        Some(_) => errors.push(PolicyDiagnostic::error(
            "invalid_field_type",
            format!("{path}.resources"),
            stmt_idx,
            "`resources` must be an array of resource strings.",
        )),
    }

    let mut when = BTreeMap::new();
    match obj.get("when") {
        None | Some(serde_json::Value::Null) => {}
        Some(serde_json::Value::Object(cond_map)) => {
            if cond_map.len() > POLICY_MAX_CONDITIONS {
                errors.push(PolicyDiagnostic::error(
                    "too_many_conditions",
                    format!("{path}.when"),
                    stmt_idx,
                    format!("Policy statement exceeds max {POLICY_MAX_CONDITIONS} conditions."),
                ));
            }
            for (attr, op_val) in cond_map {
                let cond_path = format!("{path}.when.{attr}");
                if attr.trim().is_empty() {
                    errors.push(PolicyDiagnostic::error(
                        "empty_condition_key",
                        format!("{path}.when"),
                        stmt_idx,
                        "Condition attribute name cannot be empty.",
                    ));
                    continue;
                }
                if let Some(op) =
                    validate_json_condition_op(attr, op_val, &cond_path, stmt_idx, errors)
                {
                    when.insert(attr.clone(), op);
                }
            }
        }
        Some(_) => errors.push(PolicyDiagnostic::error(
            "invalid_field_type",
            format!("{path}.when"),
            stmt_idx,
            "`when` must be an object mapping attribute names to condition operators.",
        )),
    }

    effect.map(|eff| PolicyStatement {
        id,
        description,
        effect: eff,
        actions,
        resources,
        when,
    })
}

fn validate_json_condition_op(
    attr: &str,
    val: &serde_json::Value,
    path: &str,
    stmt_idx: Option<usize>,
    errors: &mut Vec<PolicyDiagnostic>,
) -> Option<ConditionOp> {
    let Some(map) = val.as_object() else {
        errors.push(PolicyDiagnostic::error(
            "invalid_condition",
            path,
            stmt_idx,
            format!(
                "Condition for `{attr}` must be an object with one operator (e.g. `{{\"eq\": ...}}`)."
            ),
        ));
        return None;
    };

    if map.len() != 1 {
        errors.push(PolicyDiagnostic::error(
            "invalid_condition",
            path,
            stmt_idx,
            format!(
                "Condition for `{attr}` must specify exactly one operator (got {}).",
                map.len()
            ),
        ));
        return None;
    }

    let op_name = map.keys().next().map(String::as_str).unwrap_or_default();
    if !VALID_CONDITION_OPERATORS.contains(&op_name) {
        errors.push(PolicyDiagnostic::error(
            "invalid_condition_operator",
            format!("{path}.{op_name}"),
            stmt_idx,
            format!(
                "Unknown condition operator `{op_name}` on `{attr}`. Valid operators: {}.",
                VALID_CONDITION_OPERATORS.join(", ")
            ),
        ));
        return None;
    }

    let op: ConditionOp = match serde_json::from_value(val.clone()) {
        Ok(op) => op,
        Err(err) => {
            errors.push(PolicyDiagnostic::error(
                "invalid_condition",
                format!("{path}.{op_name}"),
                stmt_idx,
                format!("Invalid `{op_name}` condition value on `{attr}`: {err}"),
            ));
            return None;
        }
    };

    if let Err(msg) = compile_condition(&op) {
        errors.push(PolicyDiagnostic::error(
            "invalid_condition",
            format!("{path}.{op_name}"),
            stmt_idx,
            msg,
        ));
        return None;
    }

    Some(op)
}

fn validate_typed_statement(
    stmt: &PolicyStatement,
    path: &str,
    stmt_idx: Option<usize>,
    errors: &mut Vec<PolicyDiagnostic>,
) {
    if stmt.actions.is_empty() {
        errors.push(PolicyDiagnostic::error(
            "empty_actions",
            format!("{path}.actions"),
            stmt_idx,
            "Policy statement needs at least one action.",
        ));
    } else if stmt.actions.len() > POLICY_MAX_ACTIONS {
        errors.push(PolicyDiagnostic::error(
            "too_many_actions",
            format!("{path}.actions"),
            stmt_idx,
            format!("Policy statement exceeds max {POLICY_MAX_ACTIONS} actions."),
        ));
    }

    for (idx, raw) in stmt.actions.iter().enumerate() {
        if let Err(msg) = compile_action(raw) {
            errors.push(PolicyDiagnostic::error(
                "invalid_action",
                format!("{path}.actions[{idx}]"),
                stmt_idx,
                msg,
            ));
        }
    }

    if stmt.resources.is_empty() {
        errors.push(PolicyDiagnostic::error(
            "empty_resources",
            format!("{path}.resources"),
            stmt_idx,
            "Policy statement needs at least one resource.",
        ));
    } else if stmt.resources.len() > POLICY_MAX_RESOURCES {
        errors.push(PolicyDiagnostic::error(
            "too_many_resources",
            format!("{path}.resources"),
            stmt_idx,
            format!("Policy statement exceeds max {POLICY_MAX_RESOURCES} resources."),
        ));
    }

    let all_file_actions = !stmt.actions.is_empty()
        && stmt
            .actions
            .iter()
            .all(|a| normalize_action(a).starts_with("file:"));
    for (idx, raw) in stmt.resources.iter().enumerate() {
        if let Err(msg) = compile_resource_for_actions(raw, all_file_actions) {
            errors.push(PolicyDiagnostic::error(
                "invalid_resource",
                format!("{path}.resources[{idx}]"),
                stmt_idx,
                msg,
            ));
        }
    }

    if stmt.when.len() > POLICY_MAX_CONDITIONS {
        errors.push(PolicyDiagnostic::error(
            "too_many_conditions",
            format!("{path}.when"),
            stmt_idx,
            format!("Policy statement exceeds max {POLICY_MAX_CONDITIONS} conditions."),
        ));
    }

    for (attr, op) in &stmt.when {
        let cond_path = format!("{path}.when.{attr}");
        if attr.trim().is_empty() {
            errors.push(PolicyDiagnostic::error(
                "empty_condition_key",
                format!("{path}.when"),
                stmt_idx,
                "Condition attribute name cannot be empty.",
            ));
            continue;
        }
        if let Err(msg) = compile_condition(op) {
            errors.push(PolicyDiagnostic::error(
                "invalid_condition",
                cond_path,
                stmt_idx,
                msg,
            ));
        }
    }
}

fn collect_policy_warnings(
    statements: &[PolicyStatement],
    protocol_hint: Option<&str>,
    warnings: &mut Vec<PolicyDiagnostic>,
) {
    let normalized_hint = protocol_hint
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty() && s != "any");

    let mut seen_fingerprints: HashMap<String, usize> = HashMap::new();
    let mut unconditional_denies: Vec<(usize, Vec<CompiledAction>, Vec<CompiledResource>)> =
        Vec::new();
    let mut compiled_allows: Vec<(usize, Vec<CompiledAction>, Vec<String>)> = Vec::new();

    for (idx, stmt) in statements.iter().enumerate() {
        let stmt_path = format!("statements[{idx}]");
        let norm_actions: Vec<String> = stmt.actions.iter().map(|a| normalize_action(a)).collect();
        let all_http_actions =
            !norm_actions.is_empty() && norm_actions.iter().all(|a| a.starts_with("http:"));
        let all_file_actions =
            !norm_actions.is_empty() && norm_actions.iter().all(|a| a.starts_with("file:"));

        if let Some(hint) = normalized_hint.as_deref() {
            for (a_idx, action) in norm_actions.iter().enumerate() {
                if let Some((proto, _)) = action.split_once(':')
                    && proto != "*"
                    && proto != hint
                {
                    warnings.push(PolicyDiagnostic::warning(
                        "protocol_mismatch",
                        format!("{stmt_path}.actions[{a_idx}]"),
                        Some(idx),
                        format!(
                            "Action `{action}` targets `{proto}`, while this policy is scoped to `{hint}`."
                        ),
                    ));
                }
            }
        }

        if all_http_actions {
            for (r_idx, res) in stmt.resources.iter().enumerate() {
                let trimmed = res.trim();
                if trimmed != "*" && !trimmed.starts_with('/') {
                    warnings.push(PolicyDiagnostic::warning(
                        "http_resource_missing_slash",
                        format!("{stmt_path}.resources[{r_idx}]"),
                        Some(idx),
                        format!(
                            "HTTP resource `{trimmed}` does not start with `/`; HTTP paths typically look like `/v1/**`."
                        ),
                    ));
                }
            }
        }

        if all_file_actions {
            for (r_idx, res) in stmt.resources.iter().enumerate() {
                let trimmed = res.trim();
                if trimmed != "*" && !trimmed.starts_with('/') {
                    warnings.push(PolicyDiagnostic::warning(
                        "file_resource_missing_slash",
                        format!("{stmt_path}.resources[{r_idx}]"),
                        Some(idx),
                        format!(
                            "File resource `{trimmed}` does not start with `/`; file paths typically look like `/outbound/**`."
                        ),
                    ));
                }
            }
        }

        for (key, op) in &stmt.when {
            if let ConditionOp::In(list) = op
                && list.is_empty()
            {
                warnings.push(PolicyDiagnostic::warning(
                    "empty_in_condition",
                    format!("{stmt_path}.when.{key}"),
                    Some(idx),
                    format!("Condition `{key}` uses an empty `in` list and will never match."),
                ));
            }
        }

        if stmt.effect == PolicyEffect::Allow && stmt.when.is_empty() {
            let has_broad_action = norm_actions
                .iter()
                .any(|a| a == "*" || a == "*:*" || a.ends_with(":*"));
            let has_broad_resource = stmt
                .resources
                .iter()
                .any(|r| matches!(r.trim(), "*" | "/**"));
            if has_broad_action && has_broad_resource {
                warnings.push(PolicyDiagnostic::warning(
                    "overly_broad_allow",
                    &stmt_path,
                    Some(idx),
                    "Unconditional wildcard allow (`*` / `/**`) grants broad access across resources.",
                ));
            }
        }

        let fp = format!(
            "{:?}|{}|{}|{:?}",
            stmt.effect,
            norm_actions.join(","),
            stmt.resources
                .iter()
                .map(|r| r.trim())
                .collect::<Vec<_>>()
                .join(","),
            stmt.when
        );
        if let Some(first_idx) = seen_fingerprints.get(&fp) {
            warnings.push(PolicyDiagnostic::warning(
                "duplicate_statement",
                &stmt_path,
                Some(idx),
                format!(
                    "Rule #{idx_1} duplicates rule #{first_1} with identical effect, actions, resources, and conditions.",
                    idx_1 = idx + 1,
                    first_1 = first_idx + 1,
                ),
            ));
        } else {
            seen_fingerprints.insert(fp, idx);
        }

        let compiled_actions: Vec<CompiledAction> = stmt
            .actions
            .iter()
            .filter_map(|a| compile_action(a).ok())
            .collect();
        let compiled_resources: Vec<CompiledResource> = stmt
            .resources
            .iter()
            .filter_map(|r| compile_resource_for_actions(r, all_file_actions).ok())
            .collect();

        if stmt.effect == PolicyEffect::Deny && stmt.when.is_empty() {
            unconditional_denies.push((idx, compiled_actions, compiled_resources));
        } else if stmt.effect == PolicyEffect::Allow {
            compiled_allows.push((
                idx,
                compiled_actions,
                stmt.resources.iter().map(|r| r.trim().to_owned()).collect(),
            ));
        }
    }

    for (allow_idx, allow_actions, allow_resources) in compiled_allows {
        if allow_actions.is_empty() || allow_resources.is_empty() {
            continue;
        }
        if let Some((deny_idx, _, _)) =
            unconditional_denies
                .iter()
                .find(|(_, deny_actions, deny_resources)| {
                    allow_actions
                        .iter()
                        .all(|aa| deny_actions.iter().any(|da| compiled_action_covers(da, aa)))
                        && allow_resources.iter().all(|ar| {
                            deny_resources
                                .iter()
                                .any(|dr| compiled_resource_covers(dr, ar))
                        })
                })
        {
            warnings.push(PolicyDiagnostic::warning(
                "shadowed_allow",
                format!("statements[{allow_idx}]"),
                Some(allow_idx),
                format!(
                    "Allow rule #{allow_num} is completely shadowed by unconditional deny rule #{deny_num}.",
                    allow_num = allow_idx + 1,
                    deny_num = deny_idx + 1,
                ),
            ));
        }
    }
}

fn compiled_action_covers(deny: &CompiledAction, allow: &CompiledAction) -> bool {
    match (deny, allow) {
        (CompiledAction::Any, _) => true,
        (CompiledAction::ProtocolAny(dp), CompiledAction::ProtocolAny(ap)) => dp == ap,
        (CompiledAction::ProtocolAny(dp), CompiledAction::Exact(ae)) => {
            ae.split_once(':').is_some_and(|(ap, _)| ap == dp)
        }
        (CompiledAction::Exact(de), CompiledAction::Exact(ae)) => de == ae,
        _ => false,
    }
}

fn compiled_resource_covers(deny: &CompiledResource, allow_raw: &str) -> bool {
    match deny {
        CompiledResource::Any => true,
        CompiledResource::HttpPath {
            segments: deny_segs,
            rest: deny_rest,
        } => {
            if !allow_raw.starts_with('/') {
                return false;
            }
            if *deny_rest && deny_segs.is_empty() {
                return true;
            }
            if !allow_raw.contains('*') {
                return resource_matches(deny, allow_raw, false);
            }
            let Ok(CompiledResource::HttpPath {
                segments: allow_segs,
                rest: allow_rest,
            }) = compile_resource_for_actions(allow_raw, false)
            else {
                return false;
            };
            if *deny_rest {
                allow_segs.len() >= deny_segs.len()
                    && deny_segs
                        .iter()
                        .zip(allow_segs.iter())
                        .all(|(ds, asg)| ds == "*" || ds == asg)
            } else {
                !allow_rest
                    && allow_segs.len() == deny_segs.len()
                    && deny_segs
                        .iter()
                        .zip(allow_segs.iter())
                        .all(|(ds, asg)| ds == "*" || ds == asg)
            }
        }
        CompiledResource::FilePath {
            segments: deny_segs,
            rest: deny_rest,
        } => {
            if !allow_raw.starts_with('/') {
                return false;
            }
            if *deny_rest && deny_segs.is_empty() {
                return true;
            }
            if !allow_raw.contains('*') {
                return resource_matches(deny, allow_raw, false);
            }
            let Ok(CompiledResource::FilePath {
                segments: allow_segs,
                rest: allow_rest,
            }) = compile_resource_for_actions(allow_raw, true)
            else {
                return false;
            };
            if *deny_rest {
                allow_segs.len() >= deny_segs.len()
                    && deny_segs
                        .iter()
                        .zip(allow_segs.iter())
                        .all(|(ds, asg)| ds == asg || segment_glob_matches(ds, asg))
            } else {
                !allow_rest
                    && allow_segs.len() == deny_segs.len()
                    && deny_segs
                        .iter()
                        .zip(allow_segs.iter())
                        .all(|(ds, asg)| ds == asg || segment_glob_matches(ds, asg))
            }
        }
        CompiledResource::Glob(pat) => {
            pat == allow_raw || (!allow_raw.contains('*') && dotted_glob_matches(pat, allow_raw))
        }
    }
}

impl CompiledPolicy {
    pub fn compile(policy: &SourcePolicy) -> Result<Self, String> {
        let canonical = normalize_raw_policy(policy)?;

        let mut referenced_attrs = HashSet::new();
        let baseline = compile_statement_list(&canonical.statements, &mut referenced_attrs)?;

        let mut grants = BTreeMap::new();
        for (key, entry) in &canonical.grants {
            let GrantEntry::Statements(raw_grant) = entry else {
                unreachable!("normalize_raw_policy always stores GrantEntry::Statements");
            };
            let compiled = compile_statement_list(raw_grant, &mut referenced_attrs)?;
            grants.insert(key.clone(), compiled);
        }

        Ok(Self {
            raw: policy.clone(),
            canonical,
            baseline,
            grants,
            referenced_attrs,
        })
    }

    /// Return the original parsed [`SourcePolicy`] document for policy inspection tools.
    pub fn raw(&self) -> &SourcePolicy {
        &self.raw
    }

    /// Return the canonicalized [`SourcePolicy`] containing only structured statements.
    pub fn canonical(&self) -> SourcePolicy {
        self.canonical.clone()
    }

    /// Return `true` when any statement references an attribute starting with `prefix`.
    pub fn needs_attr_prefix(&self, prefix: &str) -> bool {
        self.referenced_attrs.iter().any(|k| k.starts_with(prefix))
    }

    /// Evaluate the request against baseline + `pri` grants, `via` grants, and inline token `allow`.
    pub fn evaluate(&self, caller: &CallerIdentity, input: &PolicyInput) -> PolicyDecision {
        self.evaluate_with_deferred(caller, input, None)
    }

    /// Evaluate the request while optionally deferring `when` conditions whose keys start
    /// with `deferred_attr_prefix` (used during discovery such as `mcp tools/list`).
    pub fn evaluate_with_deferred(
        &self,
        caller: &CallerIdentity,
        input: &PolicyInput,
        deferred_attr_prefix: Option<&str>,
    ) -> PolicyDecision {
        if caller.principals.len() > POLICY_MAX_PRINCIPALS
            || caller.via.len() > POLICY_MAX_PRINCIPALS
            || caller.token_allow.len() > POLICY_MAX_STATEMENTS
        {
            return PolicyDecision {
                allowed: false,
                effect: "deny".to_owned(),
                matched_statement_id: None,
                matched_description: None,
                reason: "caller principals, via, or token_allow exceeds maximum limit".to_owned(),
            };
        }

        let norm_action = normalize_action(&input.action);
        if norm_action.starts_with("http:")
            && input
                .resources
                .iter()
                .any(|r| !r.starts_with('/') || is_ambiguous_http_path(r))
        {
            return PolicyDecision {
                allowed: false,
                effect: "deny".to_owned(),
                matched_statement_id: None,
                matched_description: None,
                reason: "ambiguous HTTP request path blocked".to_owned(),
            };
        }

        let attrs = enriched_attrs(caller, &input.attrs);
        if deferred_attr_prefix.is_none()
            && (attrs.contains_key(JSON_ATTR_AMBIGUOUS_KEY)
                || attrs.contains_key(JSON_ATTR_TRUNCATED_KEY))
            && (self.needs_attr_prefix("http.json.") || self.needs_attr_prefix("mcp.arg."))
        {
            return PolicyDecision {
                allowed: false,
                effect: "deny".to_owned(),
                matched_statement_id: None,
                matched_description: None,
                reason: "ambiguous or oversized JSON attributes blocked by policy".to_owned(),
            };
        }

        // Stage 1: Baseline + additive `pri` (`group:*` / `user:*`)
        let mut stage1: Vec<&CompiledStatement> = self.baseline.iter().collect();
        for principal in caller.principals.iter().take(POLICY_MAX_PRINCIPALS) {
            if is_adding_principal(principal)
                && let Some(extra) = self.grants.get(principal)
            {
                stage1.extend(extra.iter());
            }
        }

        let d1 = evaluate_set(
            &stage1,
            &input.action,
            &input.resources,
            &attrs,
            "source",
            deferred_attr_prefix,
        );
        if !d1.allowed {
            return d1;
        }

        // Stage 2: Limiting `via` grants (`token:*` / `connector:*`)
        for via in caller.via.iter().take(POLICY_MAX_PRINCIPALS) {
            if is_limiting_principal(via)
                && let Some(limit_set) = self.grants.get(via)
            {
                let refs: Vec<&CompiledStatement> = limit_set.iter().collect();
                let dv = evaluate_set(
                    &refs,
                    &input.action,
                    &input.resources,
                    &attrs,
                    via,
                    deferred_attr_prefix,
                );
                if !dv.allowed {
                    return dv;
                }
            }
        }

        // Stage 3: Inline `token_allow` rules embedded in token claims
        if !caller.token_allow.is_empty() {
            let dt = evaluate_inline_token_allow(&caller.token_allow, input, &attrs);
            if !dt.allowed {
                return dt;
            }
        }

        d1
    }
}

/// Evaluate inline `allow` rules when a source has no explicit `SourcePolicy`.
pub fn evaluate_token_allow_only(caller: &CallerIdentity, input: &PolicyInput) -> PolicyDecision {
    if caller.token_allow.is_empty() {
        return PolicyDecision {
            allowed: true,
            effect: "no_policy".to_owned(),
            matched_statement_id: None,
            matched_description: None,
            reason: "no source policy configured".to_owned(),
        };
    }
    if caller.token_allow.len() > POLICY_MAX_STATEMENTS {
        return PolicyDecision {
            allowed: false,
            effect: "deny".to_owned(),
            matched_statement_id: None,
            matched_description: None,
            reason: "caller token_allow exceeds maximum limit".to_owned(),
        };
    }
    let attrs = enriched_attrs(caller, &input.attrs);
    evaluate_inline_token_allow(&caller.token_allow, input, &attrs)
}

fn evaluate_inline_token_allow(
    lines: &[String],
    input: &PolicyInput,
    attrs: &BTreeMap<String, serde_json::Value>,
) -> PolicyDecision {
    let mut parsed = Vec::with_capacity(lines.len());
    for line in lines {
        match parse_shorthand_statement(PolicyEffect::Allow, line) {
            Ok(stmt) => parsed.push(stmt),
            Err(err) => {
                return PolicyDecision {
                    allowed: false,
                    effect: "deny".to_owned(),
                    matched_statement_id: None,
                    matched_description: None,
                    reason: format!("invalid token allow rule: {err}"),
                };
            }
        }
    }
    let mut dummy_attrs = HashSet::new();
    match compile_statement_list(&parsed, &mut dummy_attrs) {
        Ok(compiled) => {
            let refs: Vec<&CompiledStatement> = compiled.iter().collect();
            evaluate_set(
                &refs,
                &input.action,
                &input.resources,
                attrs,
                "token_allow",
                None,
            )
        }
        Err(err) => PolicyDecision {
            allowed: false,
            effect: "deny".to_owned(),
            matched_statement_id: None,
            matched_description: None,
            reason: format!("invalid token allow rule: {err}"),
        },
    }
}

fn evaluate_set(
    statements: &[&CompiledStatement],
    action: &str,
    resources: &[String],
    attrs: &BTreeMap<String, serde_json::Value>,
    scope_label: &str,
    deferred_attr_prefix: Option<&str>,
) -> PolicyDecision {
    let normalized_action = normalize_action(action);
    let targets: Vec<String> = if resources.is_empty() {
        vec!["*".to_owned()]
    } else {
        resources.to_vec()
    };

    // 1. Explicit Deny across EVERY resource beats any Allow
    for res in &targets {
        for stmt in statements.iter().filter(|s| s.effect == PolicyEffect::Deny) {
            if statement_matches(stmt, &normalized_action, res, attrs, deferred_attr_prefix) {
                let desc = stmt.description.as_deref().unwrap_or("explicit deny rule");
                return PolicyDecision {
                    allowed: false,
                    effect: "deny".to_owned(),
                    matched_statement_id: stmt.id.clone(),
                    matched_description: stmt.description.clone(),
                    reason: format!("blocked by {scope_label} deny rule on `{res}` ({desc})"),
                };
            }
        }
    }

    // 2. Every target resource must match at least one Allow statement
    let mut first_allow: Option<&CompiledStatement> = None;
    for res in &targets {
        let matched = statements
            .iter()
            .filter(|s| s.effect == PolicyEffect::Allow)
            .find(|s| statement_matches(s, &normalized_action, res, attrs, deferred_attr_prefix))
            .copied();
        match matched {
            Some(stmt) => {
                if first_allow.is_none() {
                    first_allow = Some(stmt);
                }
            }
            None => {
                return PolicyDecision {
                    allowed: false,
                    effect: "default_deny".to_owned(),
                    matched_statement_id: None,
                    matched_description: None,
                    reason: format!(
                        "no {scope_label} allow rule permitted `{normalized_action}` on `{res}`"
                    ),
                };
            }
        }
    }

    let matched = first_allow.expect("targets non-empty");
    PolicyDecision {
        allowed: true,
        effect: "allow".to_owned(),
        matched_statement_id: matched.id.clone(),
        matched_description: matched.description.clone(),
        reason: matched
            .description
            .clone()
            .unwrap_or_else(|| format!("allowed `{normalized_action}` by {scope_label} policy")),
    }
}

fn statement_matches(
    stmt: &CompiledStatement,
    normalized_action: &str,
    resource: &str,
    attrs: &BTreeMap<String, serde_json::Value>,
    deferred_attr_prefix: Option<&str>,
) -> bool {
    if !stmt
        .actions
        .iter()
        .any(|a| action_matches(a, normalized_action))
    {
        return false;
    }

    let case_insensitive_glob = normalized_action == "*" || normalized_action.starts_with("sql:");
    let resource_ok = if stmt.effect == PolicyEffect::Deny
        && normalized_action.starts_with("http:")
        && is_ambiguous_http_path(resource)
    {
        // Fail closed: any matching-action HTTP Deny blocks ambiguous paths too so
        // `/admin%2fusers` or `/x/..;1/admin` can never sidestep a deny statement.
        stmt.resources
            .iter()
            .any(|r| matches!(r, CompiledResource::Any | CompiledResource::HttpPath { .. }))
    } else {
        stmt.resources
            .iter()
            .any(|r| resource_matches(r, resource, case_insensitive_glob))
    };

    if !resource_ok {
        return false;
    }

    stmt.when.iter().all(|(key, cond)| {
        if let Some(prefixes) = deferred_attr_prefix
            && prefixes.split(',').any(|prefix| key.starts_with(prefix))
        {
            // During discovery (e.g. MCP tools/list), unknown runtime argument
            // conditions do not trigger conditional Deny rules prematurely, while
            // Allow rules remain potentially satisfiable until call-time enforcement.
            return stmt.effect == PolicyEffect::Allow;
        }
        let multi_value_http = key.starts_with("http.query.") || key.starts_with("http.header.");
        condition_matches_for_effect(cond, attrs.get(key), stmt.effect, multi_value_http)
    })
}

fn compile_statement_list(
    raw: &[PolicyStatement],
    referenced_attrs: &mut HashSet<String>,
) -> Result<Vec<CompiledStatement>, String> {
    raw.iter()
        .map(|stmt| compile_statement(stmt, referenced_attrs))
        .collect()
}

fn compile_statement(
    stmt: &PolicyStatement,
    referenced_attrs: &mut HashSet<String>,
) -> Result<CompiledStatement, String> {
    if stmt.actions.is_empty() {
        return Err("policy statement needs at least one action".to_owned());
    }
    if stmt.actions.len() > POLICY_MAX_ACTIONS {
        return Err(format!(
            "policy statement exceeds max {POLICY_MAX_ACTIONS} actions"
        ));
    }
    if stmt.resources.is_empty() {
        return Err("policy statement needs at least one resource".to_owned());
    }
    if stmt.resources.len() > POLICY_MAX_RESOURCES {
        return Err(format!(
            "policy statement exceeds max {POLICY_MAX_RESOURCES} resources"
        ));
    }
    if stmt.when.len() > POLICY_MAX_CONDITIONS {
        return Err(format!(
            "policy statement exceeds max {POLICY_MAX_CONDITIONS} conditions"
        ));
    }

    let actions = stmt
        .actions
        .iter()
        .map(|a| compile_action(a))
        .collect::<Result<Vec<_>, _>>()?;
    let all_file_actions = !actions.is_empty()
        && actions.iter().all(|a| {
            matches!(a, CompiledAction::ProtocolAny(p) if p == "file")
                || matches!(a, CompiledAction::Exact(e) if e.starts_with("file:"))
        });
    let resources = stmt
        .resources
        .iter()
        .map(|r| compile_resource_for_actions(r, all_file_actions))
        .collect::<Result<Vec<_>, _>>()?;

    let mut when = Vec::with_capacity(stmt.when.len());
    for (k, op) in &stmt.when {
        if k.trim().is_empty() {
            return Err("condition attribute name cannot be empty".to_owned());
        }
        referenced_attrs.insert(k.clone());
        when.push((k.clone(), compile_condition(op)?));
    }

    Ok(CompiledStatement {
        id: stmt.id.clone(),
        description: stmt.description.clone(),
        effect: stmt.effect,
        actions,
        resources,
        when,
    })
}

fn compile_action(raw: &str) -> Result<CompiledAction, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("policy action cannot be empty".to_owned());
    }
    if s.contains(',') || s.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err(format!("invalid policy action `{raw}`"));
    }
    if s == "*" || s == "*:*" {
        return Ok(CompiledAction::Any);
    }
    if let Some((proto_raw, verb_raw)) = s.split_once(':') {
        let proto = proto_raw.trim().to_ascii_lowercase();
        let verb = verb_raw.trim();
        if proto.is_empty()
            || !proto
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        {
            return Err(format!("invalid policy action namespace `{raw}`"));
        }
        if verb == "*" {
            return Ok(CompiledAction::ProtocolAny(proto));
        }
        if verb.is_empty()
            || verb.contains('*')
            || !verb
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'/' | b'.'))
        {
            return Err(format!("invalid policy action `{raw}`"));
        }
        return Ok(CompiledAction::Exact(normalize_action(s)));
    }
    if s.contains('/')
        || s.contains('*')
        || !s.bytes().all(|b| b.is_ascii_alphabetic() || b == b'-')
    {
        return Err(format!("invalid HTTP policy action `{raw}`"));
    }
    Ok(CompiledAction::Exact(normalize_action(s)))
}

fn normalize_action(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some((proto, verb)) = trimmed.split_once(':') {
        let p = proto.trim().to_ascii_lowercase();
        let v = verb.trim();
        let v_norm = if p == "http" {
            v.to_ascii_uppercase()
        } else {
            v.to_ascii_lowercase()
        };
        format!("{p}:{v_norm}")
    } else if trimmed == "*" {
        "*".to_owned()
    } else {
        // Bare verb (e.g. legacy "GET") defaults to HTTP
        format!("http:{}", trimmed.to_ascii_uppercase())
    }
}

fn action_matches(pattern: &CompiledAction, actual: &str) -> bool {
    match pattern {
        CompiledAction::Any => true,
        CompiledAction::ProtocolAny(proto) => {
            actual.split_once(':').is_some_and(|(p, _)| p == proto)
        }
        CompiledAction::Exact(want) => want == actual,
    }
}

fn compile_resource_for_actions(
    raw: &str,
    all_file_actions: bool,
) -> Result<CompiledResource, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("policy resource cannot be empty".to_owned());
    }
    if s.len() > POLICY_MAX_RESOURCE_LEN {
        return Err(format!(
            "policy resource exceeds max {POLICY_MAX_RESOURCE_LEN} chars"
        ));
    }
    if s == "*" {
        return Ok(CompiledResource::Any);
    }
    if s.starts_with('/') {
        if all_file_actions {
            return compile_file_path_resource(s);
        }
        validate_http_path_pattern(s)?;
        let segments = pattern_segments(s);
        let rest = segments.last().is_some_and(|seg| seg == "**");
        let segments = if rest {
            segments[..segments.len() - 1].to_vec()
        } else {
            segments
        };
        return Ok(CompiledResource::HttpPath { segments, rest });
    }
    Ok(CompiledResource::Glob(s.to_owned()))
}

fn compile_file_path_resource(path: &str) -> Result<CompiledResource, String> {
    if !path.starts_with('/') {
        return Err("file path rule must start with `/`".to_owned());
    }
    if path.contains(['\0', '\\']) || path.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err(format!(
            "file path `{path}` contains disallowed control characters or backslashes"
        ));
    }
    let segments = pattern_segments(path);
    for (idx, seg) in segments.iter().enumerate() {
        if seg.is_empty() {
            return Err(format!(
                "file path `{path}` cannot contain empty segments `//`"
            ));
        }
        if matches!(seg.as_str(), "." | "..") {
            return Err(format!(
                "file path `{path}` cannot contain `.` or `..` segments"
            ));
        }
        if seg == "**" {
            if idx + 1 != segments.len() {
                return Err("`**` is only allowed at the end of a file path".to_owned());
            }
        } else if seg.contains("**") {
            return Err(
                "double wildcard `**` must stand for an entire file path segment".to_owned(),
            );
        }
    }
    let rest = segments.last().is_some_and(|seg| seg == "**");
    let segments = if rest {
        segments[..segments.len() - 1].to_vec()
    } else {
        segments
    };
    Ok(CompiledResource::FilePath { segments, rest })
}

fn validate_http_path_pattern(path: &str) -> Result<(), String> {
    if !path.starts_with('/') {
        return Err("HTTP path rule must start with `/`".to_owned());
    }
    if path.contains(['?', '#', '\\', ','])
        || !path.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'-' | b'.'
                        | b'_'
                        | b'~'
                        | b'!'
                        | b'$'
                        | b'&'
                        | b'\''
                        | b'('
                        | b')'
                        | b'*'
                        | b'+'
                        | b';'
                        | b'='
                        | b':'
                        | b'@'
                        | b'%'
                        | b'/'
                        | b'|'
                        | b'['
                        | b']'
                )
        })
    {
        return Err(format!(
            "HTTP path `{path}` contains disallowed characters or query/fragment delimiters"
        ));
    }
    let segments = pattern_segments(path);
    for (idx, seg) in segments.iter().enumerate() {
        if seg.is_empty() {
            return Err(format!(
                "HTTP path `{path}` cannot contain empty segments `//`"
            ));
        }
        if seg == "**" {
            if idx + 1 != segments.len() {
                return Err("`**` is only allowed at the end of an HTTP path".to_owned());
            }
        } else if seg != "*" && seg.contains('*') {
            return Err("`*` must stand for an entire HTTP path segment".to_owned());
        }
    }
    Ok(())
}

fn pattern_segments(path: &str) -> Vec<String> {
    let trimmed = if path.len() > 1 && path.ends_with('/') {
        &path[..path.len() - 1]
    } else {
        path
    };
    if trimmed == "/" {
        Vec::new()
    } else {
        trimmed[1..].split('/').map(str::to_owned).collect()
    }
}

fn is_ambiguous_http_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    if lower.contains("%2f")
        || lower.contains("%5c")
        || lower.contains("%00")
        || path.contains('\\')
    {
        return true;
    }
    let trimmed = if path.len() > 1 && path.ends_with('/') {
        &path[..path.len() - 1]
    } else {
        path
    };
    if trimmed.contains("//") || (trimmed.len() > 1 && trimmed.ends_with('/')) {
        return true;
    }
    trimmed.split('/').any(segment_is_ambiguous)
}

fn segment_is_ambiguous(seg: &str) -> bool {
    if seg.contains(';') {
        return true;
    }
    if matches!(seg, "." | "..") {
        return true;
    }
    if !seg.contains('%') {
        return false;
    }
    let bytes = seg.as_bytes();
    let mut i = 0;
    let mut decoded_ascii_or_ctl = false;
    let mut decoded_buf = Vec::with_capacity(bytes.len());
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return true;
            }
            let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) else {
                return true;
            };
            let Ok(b) = u8::from_str_radix(hex, 16) else {
                return true;
            };
            // Reject percent-encoded delimiters, control chars, or unreserved RFC 3986 chars
            // (which could mask `/admin` as `/%61dmin` or `..` as `%2e%2e`).
            if b <= 0x1F
                || b == 0x7F
                || matches!(b, b'/' | b'\\' | b';')
                || b.is_ascii_alphanumeric()
                || matches!(b, b'-' | b'.' | b'_' | b'~')
            {
                decoded_ascii_or_ctl = true;
            }
            decoded_buf.push(b);
            i += 3;
        } else {
            decoded_buf.push(bytes[i]);
            i += 1;
        }
    }
    decoded_ascii_or_ctl || matches!(decoded_buf.as_slice(), b"." | b"..")
}

fn resource_matches(pattern: &CompiledResource, actual: &str, case_insensitive_glob: bool) -> bool {
    match pattern {
        CompiledResource::Any => true,
        CompiledResource::HttpPath { segments, rest } => {
            if !actual.starts_with('/') {
                return false;
            }
            if is_ambiguous_http_path(actual) {
                return *rest && segments.is_empty();
            }
            let actual_segs = pattern_segments(actual);
            if *rest {
                if actual_segs.len() < segments.len() {
                    return false;
                }
            } else if actual_segs.len() != segments.len() {
                return false;
            }
            segments
                .iter()
                .zip(actual_segs.iter())
                .all(|(want, got)| want == "*" || want == got)
        }
        CompiledResource::FilePath { segments, rest } => {
            if !actual.starts_with('/') {
                return false;
            }
            let actual_segs = pattern_segments(actual);
            if *rest {
                if actual_segs.len() < segments.len() {
                    return false;
                }
            } else if actual_segs.len() != segments.len() {
                return false;
            }
            segments
                .iter()
                .zip(actual_segs.iter())
                .all(|(want, got)| segment_glob_matches(want, got))
        }
        CompiledResource::Glob(pat) => {
            if case_insensitive_glob {
                dotted_glob_matches(&pat.to_ascii_lowercase(), &actual.to_ascii_lowercase())
            } else {
                dotted_glob_matches(pat, actual)
            }
        }
    }
}

/// Non-backtracking O(|P|*|T|) wildcard matcher where `**` crosses separators and `*` stops
/// at `.` or `/`. Used for table/tool names like `public.*` or `tool:list_*`.
fn dotted_glob_matches(pattern: &str, text: &str) -> bool {
    let pat = pattern.as_bytes();
    let txt = text.as_bytes();
    let mut tokens = Vec::with_capacity(pat.len());
    let mut i = 0;
    while i < pat.len() {
        if i + 1 < pat.len() && pat[i] == b'*' && pat[i + 1] == b'*' {
            if !matches!(tokens.last(), Some(GlobTok::DoubleStar)) {
                tokens.push(GlobTok::DoubleStar);
            }
            i += 2;
        } else if pat[i] == b'*' {
            if !matches!(
                tokens.last(),
                Some(GlobTok::SingleStar | GlobTok::DoubleStar)
            ) {
                tokens.push(GlobTok::SingleStar);
            }
            i += 1;
        } else {
            tokens.push(GlobTok::Byte(pat[i]));
            i += 1;
        }
    }

    let n = txt.len();
    let mut dp = vec![false; n + 1];
    dp[0] = true;

    for tok in tokens {
        let mut next = vec![false; n + 1];
        match tok {
            GlobTok::Byte(b) => {
                for j in 0..n {
                    if dp[j] && txt[j] == b {
                        next[j + 1] = true;
                    }
                }
            }
            GlobTok::DoubleStar => {
                let mut seen_true = false;
                for j in 0..=n {
                    if dp[j] {
                        seen_true = true;
                    }
                    next[j] = seen_true;
                }
            }
            GlobTok::SingleStar => {
                let mut active = false;
                for j in 0..=n {
                    if dp[j] {
                        active = true;
                    }
                    if active {
                        next[j] = true;
                    }
                    if j < n && matches!(txt[j], b'.' | b'/') {
                        active = false;
                    }
                }
            }
        }
        dp = next;
    }

    dp[n]
}

/// Non-backtracking O(|P|*|T|) single-segment wildcard matcher where `*` matches
/// zero or more bytes (including `.`), case-sensitive. Used for file path segments
/// like `*.csv` or `invoice-*.json`.
fn segment_glob_matches(pattern: &str, text: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    let pat = pattern.as_bytes();
    let txt = text.as_bytes();
    let n = txt.len();
    let mut dp = vec![false; n + 1];
    dp[0] = true;
    let mut prev_star = false;

    for &b in pat {
        if b == b'*' {
            if prev_star {
                continue;
            }
            prev_star = true;
            let mut active = false;
            for flag in &mut dp {
                if *flag {
                    active = true;
                }
                *flag = active;
            }
        } else {
            prev_star = false;
            let mut next = vec![false; n + 1];
            for j in 0..n {
                if dp[j] && txt[j] == b {
                    next[j + 1] = true;
                }
            }
            dp = next;
        }
    }

    dp[n]
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum GlobTok {
    Byte(u8),
    SingleStar,
    DoubleStar,
}

/// General wildcard matcher (`*` matches any sequence including `.` / `/`) for `ConditionOp::Glob`.
fn simple_glob_matches(pattern: &str, text: &str) -> bool {
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star, mut match_ti) = (None, 0usize);

    while ti < t.len() {
        if pi < p.len() && p[pi] == b'*' {
            star = Some(pi);
            pi += 1;
            match_ti = ti;
        } else if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            match_ti += 1;
            ti = match_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

fn compile_condition(op: &ConditionOp) -> Result<CompiledCondition, String> {
    match op {
        ConditionOp::Eq(v) => Ok(CompiledCondition::Eq(v.clone())),
        ConditionOp::Neq(v) => Ok(CompiledCondition::Neq(v.clone())),
        ConditionOp::In(list) => Ok(CompiledCondition::In(list.clone())),
        ConditionOp::Prefix(s) => Ok(CompiledCondition::Prefix(s.clone())),
        ConditionOp::Glob(g) => Ok(CompiledCondition::Glob(g.clone())),
        ConditionOp::Regex(pat) => {
            let re = RegexBuilder::new(pat)
                .size_limit(POLICY_REGEX_SIZE_LIMIT)
                .dfa_size_limit(POLICY_REGEX_SIZE_LIMIT)
                .build()
                .map_err(|e| format!("invalid regex condition `{pat}`: {e}"))?;
            Ok(CompiledCondition::Regex(re))
        }
        ConditionOp::Lt(n) if n.is_finite() => Ok(CompiledCondition::Lt(*n)),
        ConditionOp::Lte(n) if n.is_finite() => Ok(CompiledCondition::Lte(*n)),
        ConditionOp::Gt(n) if n.is_finite() => Ok(CompiledCondition::Gt(*n)),
        ConditionOp::Gte(n) if n.is_finite() => Ok(CompiledCondition::Gte(*n)),
        ConditionOp::Lt(_) | ConditionOp::Lte(_) | ConditionOp::Gt(_) | ConditionOp::Gte(_) => {
            Err("numeric condition value must be finite".to_owned())
        }
        ConditionOp::Cidr(raw) => {
            let (net, bits) = parse_single_cidr(raw).map_err(|e| e.to_string())?;
            Ok(CompiledCondition::Cidr(net, bits))
        }
        ConditionOp::Exists(flag) => Ok(CompiledCondition::Exists(*flag)),
    }
}

fn condition_matches_for_effect(
    cond: &CompiledCondition,
    val: Option<&serde_json::Value>,
    effect: PolicyEffect,
    multi_value_http: bool,
) -> bool {
    if multi_value_http && let Some(serde_json::Value::Array(items)) = val {
        if matches!(cond, CompiledCondition::Exists(_)) {
            return condition_matches(cond, val);
        }
        if !items.is_empty() {
            return match effect {
                PolicyEffect::Deny => items.iter().any(|item| condition_matches(cond, Some(item))),
                PolicyEffect::Allow => items.iter().all(|item| condition_matches(cond, Some(item))),
            };
        }
    }
    condition_matches(cond, val)
}

fn condition_matches(cond: &CompiledCondition, val: Option<&serde_json::Value>) -> bool {
    match cond {
        CompiledCondition::Exists(want) => val.is_some() == *want,
        _ => {
            let Some(actual) = val else {
                return false;
            };
            match cond {
                CompiledCondition::Eq(expected) => json_eq(actual, expected),
                CompiledCondition::Neq(expected) => !json_eq(actual, expected),
                CompiledCondition::In(list) => list.iter().any(|item| json_eq(actual, item)),
                CompiledCondition::Prefix(pref) => {
                    actual.as_str().is_some_and(|s| s.starts_with(pref))
                }
                CompiledCondition::Glob(pat) => {
                    actual.as_str().is_some_and(|s| simple_glob_matches(pat, s))
                }
                CompiledCondition::Regex(re) => actual.as_str().is_some_and(|s| re.is_match(s)),
                CompiledCondition::Lt(n) => actual.as_f64().is_some_and(|v| v < *n),
                CompiledCondition::Lte(n) => actual.as_f64().is_some_and(|v| v <= *n),
                CompiledCondition::Gt(n) => actual.as_f64().is_some_and(|v| v > *n),
                CompiledCondition::Gte(n) => actual.as_f64().is_some_and(|v| v >= *n),
                CompiledCondition::Cidr(net, bits) => actual
                    .as_str()
                    .and_then(|s| s.parse::<IpAddr>().ok())
                    .is_some_and(|ip| ip_in_cidr(ip, *net, *bits)),
                CompiledCondition::Exists(_) => unreachable!(),
            }
        }
    }
}

fn json_eq(a: &serde_json::Value, b: &serde_json::Value) -> bool {
    if a == b {
        return true;
    }
    if let (Some(ia), Some(ib)) = (a.as_i64(), b.as_i64()) {
        return ia == ib;
    }
    if let (Some(ua), Some(ub)) = (a.as_u64(), b.as_u64()) {
        return ua == ub;
    }
    if (a.is_i64() || a.is_u64()) && (b.is_i64() || b.is_u64()) {
        return false;
    }
    const MAX_EXACT_F64_INT: f64 = 9_007_199_254_740_992.0; // 2^53
    match (a.as_f64(), b.as_f64()) {
        (Some(x), Some(y)) if x.abs() <= MAX_EXACT_F64_INT && y.abs() <= MAX_EXACT_F64_INT => {
            (x - y).abs() == 0.0
        }
        _ => false,
    }
}

pub fn parse_shorthand_statement(
    effect: PolicyEffect,
    line: &str,
) -> Result<PolicyStatement, String> {
    if line.contains(',') {
        return Err(format!(
            "shorthand rule `{line}` cannot contain commas `,` (list each rule as its own entry)"
        ));
    }
    let words: Vec<&str> = line.split_whitespace().filter(|w| !w.is_empty()).collect();
    if words.len() < 2 {
        return Err(format!(
            "shorthand rule `{line}` needs one or more actions followed by a resource"
        ));
    }
    let resource = words[words.len() - 1].to_owned();
    let actions = words[..words.len() - 1]
        .iter()
        .map(|w| {
            if w.contains(':') {
                (*w).to_owned()
            } else if *w == "*" && !resource.starts_with('/') {
                "*".to_owned()
            } else if *w == "*" {
                "http:*".to_owned()
            } else {
                format!("http:{}", w.to_ascii_uppercase())
            }
        })
        .collect();
    Ok(PolicyStatement {
        id: None,
        description: Some(line.trim().to_owned()),
        effect,
        actions,
        resources: vec![resource],
        when: BTreeMap::new(),
    })
}

fn statement_from_legacy(rule: &LegacyPolicyRule) -> Result<PolicyStatement, String> {
    if rule.methods.is_empty() {
        return Err("legacy policy rule needs at least one method".to_owned());
    }
    let actions = rule
        .methods
        .iter()
        .map(|m| {
            let m = m.trim();
            if m == "*" {
                "http:*".to_owned()
            } else {
                format!("http:{}", m.to_ascii_uppercase())
            }
        })
        .collect();
    Ok(PolicyStatement {
        id: None,
        description: Some(format!("{} {}", rule.methods.join(" "), rule.path)),
        effect: PolicyEffect::Allow,
        actions,
        resources: vec![rule.path.clone()],
        when: BTreeMap::new(),
    })
}

fn valid_grant_key(key: &str) -> bool {
    let Some((prefix, id)) = key.split_once(':') else {
        return false;
    };
    matches!(prefix, "group" | "user" | "token" | "connector")
        && !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn is_adding_principal(key: &str) -> bool {
    key.starts_with("group:") || key.starts_with("user:")
}

fn is_limiting_principal(key: &str) -> bool {
    key.starts_with("token:") || key.starts_with("connector:")
}

fn enriched_attrs(
    caller: &CallerIdentity,
    base: &BTreeMap<String, serde_json::Value>,
) -> BTreeMap<String, serde_json::Value> {
    let mut attrs = base.clone();
    for (k, v) in &caller.claims {
        let lower = k.to_ascii_lowercase();
        if lower.starts_with("caller.")
            || lower.starts_with("http.")
            || lower.starts_with("sql.")
            || lower.starts_with("mcp.")
            || lower.starts_with("request.")
            || lower.starts_with("__json_")
        {
            continue;
        }
        attrs.entry(k.clone()).or_insert_with(|| v.clone());
    }
    if let Some(sub) = &caller.subject {
        attrs.insert(
            "caller.subject".to_owned(),
            serde_json::Value::String(sub.clone()),
        );
    } else {
        attrs.remove("caller.subject");
    }
    if let Some(lbl) = &caller.key_label {
        attrs.insert(
            "caller.key_label".to_owned(),
            serde_json::Value::String(lbl.clone()),
        );
    } else {
        attrs.remove("caller.key_label");
    }
    if let Some(ip) = &caller.peer_ip {
        attrs.insert(
            "caller.ip".to_owned(),
            serde_json::Value::String(ip.clone()),
        );
    } else {
        attrs.remove("caller.ip");
    }
    attrs.insert(
        "caller.read_only".to_owned(),
        serde_json::Value::Bool(caller.read_only),
    );
    attrs
}

/// Flatten bounded JSON values into `prefix.<dot.path>` keys for `when` conditions.
pub fn flatten_json_attrs(
    prefix: &str,
    value: &serde_json::Value,
    out: &mut BTreeMap<String, serde_json::Value>,
) {
    flatten_inner(prefix, value, out, 0);
}

fn flatten_inner(
    prefix: &str,
    value: &serde_json::Value,
    out: &mut BTreeMap<String, serde_json::Value>,
    depth: usize,
) {
    if depth >= JSON_FLATTEN_MAX_DEPTH || out.len() >= JSON_FLATTEN_MAX_KEYS {
        out.insert(
            JSON_ATTR_TRUNCATED_KEY.to_owned(),
            serde_json::Value::Bool(true),
        );
        return;
    }
    match value {
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                if out.len() >= JSON_FLATTEN_MAX_KEYS {
                    out.insert(
                        JSON_ATTR_TRUNCATED_KEY.to_owned(),
                        serde_json::Value::Bool(true),
                    );
                    break;
                }
                if k.contains('.') {
                    out.insert(
                        JSON_ATTR_AMBIGUOUS_KEY.to_owned(),
                        serde_json::Value::Bool(true),
                    );
                    continue;
                }
                let next_key = format!("{prefix}.{k}");
                if matches!(v, serde_json::Value::Object(_)) {
                    flatten_inner(&next_key, v, out, depth + 1);
                } else {
                    if out.contains_key(&next_key) {
                        out.insert(
                            JSON_ATTR_AMBIGUOUS_KEY.to_owned(),
                            serde_json::Value::Bool(true),
                        );
                    }
                    out.insert(next_key, v.clone());
                }
            }
        }
        other => {
            if out.contains_key(prefix) {
                out.insert(
                    JSON_ATTR_AMBIGUOUS_KEY.to_owned(),
                    serde_json::Value::Bool(true),
                );
            }
            out.insert(prefix.to_owned(), other.clone());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn caller_anon() -> CallerIdentity {
        CallerIdentity::default()
    }

    #[test]
    fn explicit_deny_beats_allow_and_hardens_ambiguous_paths() {
        let policy = CompiledPolicy::compile(&SourcePolicy {
            allow: vec!["GET HEAD /v1/**".into()],
            deny: vec!["* /v1/payouts/**".into()],
            ..Default::default()
        })
        .unwrap();

        let ok = policy.evaluate(
            &caller_anon(),
            &PolicyInput {
                action: "http:GET".into(),
                resources: vec!["/v1/orders/123".into()],
                attrs: BTreeMap::new(),
            },
        );
        assert!(ok.allowed);

        // Exact deny
        let blocked = policy.evaluate(
            &caller_anon(),
            &PolicyInput {
                action: "http:GET".into(),
                resources: vec!["/v1/payouts/po_1".into()],
                attrs: BTreeMap::new(),
            },
        );
        assert!(!blocked.allowed);
        assert_eq!(blocked.effect, "deny");

        // Ambiguous path smuggling attempt must also be denied!
        for bad_path in [
            "/v1/payouts%2fpo_1",
            "/v1//payouts/po_1",
            "/v1/..;x/payouts",
        ] {
            let smuggled = policy.evaluate(
                &caller_anon(),
                &PolicyInput {
                    action: "http:GET".into(),
                    resources: vec![bad_path.into()],
                    attrs: BTreeMap::new(),
                },
            );
            assert!(!smuggled.allowed, "expected deny for {bad_path}");
        }
    }

    #[test]
    fn narrower_http_allow_blocks_ambiguous_paths_and_enforces_segments() {
        let policy = CompiledPolicy::compile(&SourcePolicy {
            rules: vec![LegacyPolicyRule {
                methods: vec!["POST".into()],
                path: "/query/*".into(),
            }],
            ..Default::default()
        })
        .unwrap();

        assert!(
            policy
                .evaluate(
                    &caller_anon(),
                    &PolicyInput {
                        action: "http:POST".into(),
                        resources: vec!["/query/orders/".into()],
                        attrs: BTreeMap::new(),
                    },
                )
                .allowed
        );
        assert!(
            !policy
                .evaluate(
                    &caller_anon(),
                    &PolicyInput {
                        action: "http:POST".into(),
                        resources: vec!["/query/orders/extra".into()],
                        attrs: BTreeMap::new(),
                    },
                )
                .allowed
        );
        assert!(
            !policy
                .evaluate(
                    &caller_anon(),
                    &PolicyInput {
                        action: "http:POST".into(),
                        resources: vec!["/query/a%2fb".into()],
                        attrs: BTreeMap::new(),
                    },
                )
                .allowed
        );
    }

    #[test]
    fn evaluates_sql_multi_resource_mcp_and_flexible_comparators() {
        let mut when_refund = BTreeMap::new();
        when_refund.insert("http.json.amount".into(), ConditionOp::Lte(5000.0));
        when_refund.insert(
            "http.json.currency".into(),
            ConditionOp::In(vec!["usd".into(), "eur".into()]),
        );
        when_refund.insert("caller.ip".into(), ConditionOp::Cidr("10.0.0.0/8".into()));

        let mut when_mcp = BTreeMap::new();
        when_mcp.insert(
            "mcp.arg.repo".into(),
            ConditionOp::Regex("^tacive/[a-z0-9-]+$".into()),
        );

        let policy = CompiledPolicy::compile(&SourcePolicy {
            statements: vec![
                PolicyStatement {
                    id: Some("sql_read".into()),
                    description: Some("Allow public schema selects".into()),
                    effect: PolicyEffect::Allow,
                    actions: vec!["sql:select".into()],
                    resources: vec!["public.*".into()],
                    when: BTreeMap::new(),
                },
                PolicyStatement {
                    id: Some("sql_no_pii".into()),
                    description: Some("Block PII tables".into()),
                    effect: PolicyEffect::Deny,
                    actions: vec!["sql:*".into()],
                    resources: vec!["public.users_pii".into()],
                    when: BTreeMap::new(),
                },
                PolicyStatement {
                    id: Some("refund_cap".into()),
                    description: Some("Cap USD/EUR refunds from internal network".into()),
                    effect: PolicyEffect::Allow,
                    actions: vec!["http:POST".into()],
                    resources: vec!["/v1/refunds".into()],
                    when: when_refund,
                },
                PolicyStatement {
                    id: Some("mcp_issues".into()),
                    description: None,
                    effect: PolicyEffect::Allow,
                    actions: vec!["mcp:tools/call".into()],
                    resources: vec!["tool:create_*".into()],
                    when: when_mcp,
                },
            ],
            ..Default::default()
        })
        .unwrap();

        assert!(policy.needs_attr_prefix("http.json."));
        assert!(!policy.needs_attr_prefix("http.header."));

        // SQL JOIN touching safe tables passes; touching users_pii fails
        assert!(
            policy
                .evaluate(
                    &caller_anon(),
                    &PolicyInput {
                        action: "sql:select".into(),
                        resources: vec!["public.orders".into(), "public.items".into()],
                        attrs: BTreeMap::new(),
                    },
                )
                .allowed
        );
        let pii = policy.evaluate(
            &caller_anon(),
            &PolicyInput {
                action: "sql:select".into(),
                resources: vec!["public.orders".into(), "public.users_pii".into()],
                attrs: BTreeMap::new(),
            },
        );
        assert!(!pii.allowed);
        assert_eq!(pii.matched_statement_id.as_deref(), Some("sql_no_pii"));

        // JSON + CIDR condition check
        let mut attrs = BTreeMap::new();
        flatten_json_attrs(
            "http.json",
            &serde_json::json!({ "amount": 4200, "currency": "usd" }),
            &mut attrs,
        );
        let mut caller = caller_anon();
        caller.peer_ip = Some("10.1.2.3".into());
        assert!(
            policy
                .evaluate(
                    &caller,
                    &PolicyInput {
                        action: "http:POST".into(),
                        resources: vec!["/v1/refunds".into()],
                        attrs: attrs.clone(),
                    },
                )
                .allowed
        );

        // Exceeding lte cap fails
        attrs.insert("http.json.amount".into(), serde_json::json!(9000));
        assert!(
            !policy
                .evaluate(
                    &caller,
                    &PolicyInput {
                        action: "http:POST".into(),
                        resources: vec!["/v1/refunds".into()],
                        attrs,
                    },
                )
                .allowed
        );

        // MCP regex guard
        let mut mcp_attrs = BTreeMap::new();
        mcp_attrs.insert("mcp.arg.repo".into(), serde_json::json!("tacive/core"));
        assert!(
            policy
                .evaluate(
                    &caller_anon(),
                    &PolicyInput {
                        action: "mcp:tools/call".into(),
                        resources: vec!["tool:create_issue".into()],
                        attrs: mcp_attrs,
                    },
                )
                .allowed
        );
    }

    #[test]
    fn validates_bad_rules_and_bounds() {
        assert!(
            CompiledPolicy::compile(&SourcePolicy {
                allow: vec!["GET /v1/**/bad".into()],
                ..Default::default()
            })
            .is_err()
        );

        let mut bad_when = BTreeMap::new();
        bad_when.insert("x".into(), ConditionOp::Regex("[unclosed".into()));
        assert!(
            CompiledPolicy::compile(&SourcePolicy {
                statements: vec![PolicyStatement {
                    id: None,
                    description: None,
                    effect: PolicyEffect::Allow,
                    actions: vec!["*".into()],
                    resources: vec!["*".into()],
                    when: bad_when,
                }],
                ..Default::default()
            })
            .is_err()
        );
    }

    #[test]
    fn deferred_attr_evaluation_preserves_arg_guarded_allow_and_conditional_deny_during_discovery()
    {
        let mut allow_when = BTreeMap::new();
        allow_when.insert(
            "mcp.arg.repo".into(),
            ConditionOp::Eq(serde_json::json!("org/public")),
        );

        let mut conditional_deny_when = BTreeMap::new();
        conditional_deny_when.insert(
            "mcp.arg.repo".into(),
            ConditionOp::Eq(serde_json::json!("org/secret")),
        );

        let policy = CompiledPolicy::compile(&SourcePolicy {
            statements: vec![
                PolicyStatement {
                    id: Some("allow_create".into()),
                    description: None,
                    effect: PolicyEffect::Allow,
                    actions: vec!["mcp:tools/call".into()],
                    resources: vec!["tool:create_issue".into()],
                    when: allow_when,
                },
                PolicyStatement {
                    id: Some("deny_create_secret_repo".into()),
                    description: None,
                    effect: PolicyEffect::Deny,
                    actions: vec!["mcp:tools/call".into()],
                    resources: vec!["tool:create_issue".into()],
                    when: conditional_deny_when,
                },
                PolicyStatement {
                    id: Some("deny_delete".into()),
                    description: None,
                    effect: PolicyEffect::Deny,
                    actions: vec!["mcp:tools/call".into()],
                    resources: vec!["tool:delete_repo".into()],
                    when: BTreeMap::new(),
                },
            ],
            ..Default::default()
        })
        .unwrap();

        let mut list_attrs = BTreeMap::new();
        list_attrs.insert("mcp.tool".into(), serde_json::json!("create_issue"));
        let list_create = policy.evaluate_with_deferred(
            &caller_anon(),
            &PolicyInput {
                action: "mcp:tools/call".into(),
                resources: vec!["tool:create_issue".into()],
                attrs: list_attrs,
            },
            Some("mcp.arg."),
        );
        assert!(
            list_create.allowed,
            "create_issue should remain visible in tools/list"
        );

        let list_delete = policy.evaluate_with_deferred(
            &caller_anon(),
            &PolicyInput {
                action: "mcp:tools/call".into(),
                resources: vec!["tool:delete_repo".into()],
                attrs: BTreeMap::new(),
            },
            Some("mcp.arg."),
        );
        assert!(
            !list_delete.allowed,
            "unconditional deny must still hide tool"
        );

        // Strict call-time evaluation still denies org/secret.
        let mut call_secret_attrs = BTreeMap::new();
        call_secret_attrs.insert("mcp.arg.repo".into(), serde_json::json!("org/secret"));
        assert!(
            !policy
                .evaluate(
                    &caller_anon(),
                    &PolicyInput {
                        action: "mcp:tools/call".into(),
                        resources: vec!["tool:create_issue".into()],
                        attrs: call_secret_attrs,
                    },
                )
                .allowed
        );
    }

    #[test]
    fn security_regressions_policy_hardening() {
        // C1: Ambiguous paths are denied fail-closed even under `allow = ["GET /**"]`.
        let wide_allow = CompiledPolicy::compile(&SourcePolicy {
            allow: vec!["GET /**".into()],
            ..Default::default()
        })
        .unwrap();
        for bad_path in [
            "/v1/../admin",
            "/v1/./admin",
            "/v1/%2e%2e/admin",
            "/v1/%61dmin",
            "/v1/admin;v=1",
            "/v1/admin%5csecret",
            "/v1//admin",
        ] {
            assert!(
                !wide_allow
                    .evaluate(
                        &caller_anon(),
                        &PolicyInput {
                            action: "http:get".into(),
                            resources: vec![bad_path.into()],
                            attrs: BTreeMap::new(),
                        },
                    )
                    .allowed,
                "expected ambiguous path {bad_path} to be denied under GET /**"
            );
        }

        // Case-insensitive SQL table matching (e.g. `Public.Users_PII` caught by `sql:* public.users_pii`).
        let sql_policy = CompiledPolicy::compile(&SourcePolicy {
            allow: vec!["SQL SELECT".into()],
            deny: vec!["SQL SELECT ON public.users_pii".into()],
            ..Default::default()
        })
        .unwrap();
        assert!(
            !sql_policy
                .evaluate(
                    &caller_anon(),
                    &PolicyInput {
                        action: "sql:select".into(),
                        resources: vec!["Public.Users_PII".into()],
                        attrs: BTreeMap::new(),
                    },
                )
                .allowed
        );

        // Comma-separated shorthand action strings are rejected at compile time.
        assert!(
            CompiledPolicy::compile(&SourcePolicy {
                statements: vec![PolicyStatement {
                    id: None,
                    description: None,
                    effect: PolicyEffect::Allow,
                    actions: vec!["http:get,http:post".into()],
                    resources: vec!["/**".into()],
                    when: BTreeMap::new(),
                }],
                ..Default::default()
            })
            .is_err()
        );

        // Authoritative caller.* attributes cannot be spoofed by untrusted caller claims/inputs.
        let mut caller_with_spoofed_claim = caller_anon();
        caller_with_spoofed_claim
            .claims
            .insert("caller.subject".into(), serde_json::json!("admin"));
        let role_policy = CompiledPolicy::compile(&SourcePolicy {
            statements: vec![PolicyStatement {
                id: None,
                description: None,
                effect: PolicyEffect::Allow,
                actions: vec!["http:get".into()],
                resources: vec!["/ok".into()],
                when: BTreeMap::from([(
                    "caller.subject".into(),
                    ConditionOp::Eq(serde_json::json!("admin")),
                )]),
            }],
            ..Default::default()
        })
        .unwrap();
        let mut spoofed_input = BTreeMap::new();
        spoofed_input.insert("caller.subject".into(), serde_json::json!("admin"));
        assert!(
            !role_policy
                .evaluate(
                    &caller_with_spoofed_claim,
                    &PolicyInput {
                        action: "http:get".into(),
                        resources: vec!["/ok".into()],
                        attrs: spoofed_input,
                    },
                )
                .allowed
        );

        // Exact large-integer equality (2^53 + 1 != 2^53) and float canonicalization (1 == 1.0).
        let big_int_policy = CompiledPolicy::compile(&SourcePolicy {
            statements: vec![PolicyStatement {
                id: None,
                description: None,
                effect: PolicyEffect::Allow,
                actions: vec!["http:post".into()],
                resources: vec!["/pay".into()],
                when: BTreeMap::from([(
                    "request.body.id".into(),
                    ConditionOp::Eq(serde_json::json!(9007199254740993_i64)),
                )]),
            }],
            ..Default::default()
        })
        .unwrap();
        assert!(
            !big_int_policy
                .evaluate(
                    &caller_anon(),
                    &PolicyInput {
                        action: "http:post".into(),
                        resources: vec!["/pay".into()],
                        attrs: BTreeMap::from([(
                            "request.body.id".into(),
                            serde_json::json!(9007199254740992_i64),
                        )]),
                    },
                )
                .allowed
        );

        // Duplicate JSON keys fail closed in parse_json_strict_no_dup_keys.
        assert!(parse_json_strict_no_dup_keys(br#"{"role":"user","role":"admin"}"#).is_err());

        // HPP array handling: Allow requires EVERY value in `http.query.role` to match;
        // Deny fires if ANY value matches.
        let hpp_allow = CompiledPolicy::compile(&SourcePolicy {
            statements: vec![PolicyStatement {
                id: None,
                description: None,
                effect: PolicyEffect::Allow,
                actions: vec!["http:get".into()],
                resources: vec!["/search".into()],
                when: BTreeMap::from([(
                    "http.query.role".into(),
                    ConditionOp::Eq(serde_json::json!("viewer")),
                )]),
            }],
            ..Default::default()
        })
        .unwrap();
        assert!(
            !hpp_allow
                .evaluate(
                    &caller_anon(),
                    &PolicyInput {
                        action: "http:get".into(),
                        resources: vec!["/search".into()],
                        attrs: BTreeMap::from([(
                            "http.query.role".into(),
                            serde_json::json!(["viewer", "admin"]),
                        )]),
                    },
                )
                .allowed
        );

        let hpp_deny = CompiledPolicy::compile(&SourcePolicy {
            allow: vec!["GET /search".into()],
            statements: vec![PolicyStatement {
                id: None,
                description: None,
                effect: PolicyEffect::Deny,
                actions: vec!["http:get".into()],
                resources: vec!["/search".into()],
                when: BTreeMap::from([(
                    "http.query.role".into(),
                    ConditionOp::Eq(serde_json::json!("admin")),
                )]),
            }],
            ..Default::default()
        })
        .unwrap();
        assert!(
            !hpp_deny
                .evaluate(
                    &caller_anon(),
                    &PolicyInput {
                        action: "http:get".into(),
                        resources: vec!["/search".into()],
                        attrs: BTreeMap::from([(
                            "http.query.role".into(),
                            serde_json::json!(["viewer", "admin"]),
                        )]),
                    },
                )
                .allowed
        );

        // Dot keys inside JSON objects mark ambiguous and fail closed when policy inspects `http.json.*`.
        let json_allow = CompiledPolicy::compile(&SourcePolicy {
            statements: vec![PolicyStatement {
                id: None,
                description: None,
                effect: PolicyEffect::Allow,
                actions: vec!["http:post".into()],
                resources: vec!["/submit".into()],
                when: BTreeMap::from([(
                    "http.json.mode".into(),
                    ConditionOp::Eq(serde_json::json!("safe")),
                )]),
            }],
            ..Default::default()
        })
        .unwrap();
        let mut flat = BTreeMap::new();
        flatten_json_attrs(
            "http.json",
            &serde_json::json!({ "mode": "safe", "evil.key": 1 }),
            &mut flat,
        );
        assert_eq!(
            flat.get(JSON_ATTR_AMBIGUOUS_KEY),
            Some(&serde_json::json!(true))
        );
        assert!(
            !json_allow
                .evaluate(
                    &caller_anon(),
                    &PolicyInput {
                        action: "http:post".into(),
                        resources: vec!["/submit".into()],
                        attrs: flat,
                    },
                )
                .allowed
        );

        // DP dotted_glob_matches handles worst-case backtracking globs without exponential blowup.
        assert!(!dotted_glob_matches(
            "*.*.*.*.*.*.*.*.*.*.*.*",
            "a.a.a.a.a.a.a.a.a.a.a"
        ));
        assert!(dotted_glob_matches("**.v2", "a.b.c.v2"));
    }

    #[test]
    fn canonicalize_source_policy_folds_shorthands_legacy_and_grants_with_identical_decisions() {
        let original = SourcePolicy {
            statements: vec![PolicyStatement {
                id: Some("allow-refund".into()),
                description: Some("Capped refund".into()),
                effect: PolicyEffect::Allow,
                actions: vec!["http:POST".into()],
                resources: vec!["/v1/refunds".into()],
                when: BTreeMap::from([("http.json.amount".into(), ConditionOp::Lte(1000.0))]),
            }],
            allow: vec![
                "GET HEAD /v1/orders/**".into(),
                "sql:select public.*".into(),
                "mcp:tools/call tool:list_*".into(),
            ],
            deny: vec!["DELETE /**".into()],
            rules: vec![LegacyPolicyRule {
                methods: vec!["GET".into()],
                path: "/health".into(),
            }],
            grants: BTreeMap::from([
                (
                    "group:eng".into(),
                    GrantEntry::Shorthands(vec!["POST /v1/admin/**".into()]),
                ),
                (
                    "group:legacy".into(),
                    GrantEntry::LegacyRules(vec![LegacyPolicyRule {
                        methods: vec!["OPTIONS".into()],
                        path: "/v1/**".into(),
                    }]),
                ),
                (
                    "token:ci".into(),
                    GrantEntry::Statements(vec![PolicyStatement {
                        id: None,
                        description: None,
                        effect: PolicyEffect::Allow,
                        actions: vec!["http:GET".into()],
                        resources: vec!["/**".into()],
                        when: BTreeMap::new(),
                    }]),
                ),
            ]),
        };

        let compiled_orig = CompiledPolicy::compile(&original).unwrap();
        let canonical = canonicalize_source_policy(&original).unwrap();
        assert_eq!(canonical, compiled_orig.canonical());
        assert!(canonical.allow.is_empty());
        assert!(canonical.deny.is_empty());
        assert!(canonical.rules.is_empty());
        assert_eq!(canonical.statements.len(), 6);
        assert!(
            canonical
                .grants
                .values()
                .all(|entry| matches!(entry, GrantEntry::Statements(_)))
        );

        let compiled_canon = CompiledPolicy::compile(&canonical).unwrap();

        let eng_caller = CallerIdentity {
            principals: vec!["group:eng".into()],
            ..CallerIdentity::default()
        };
        let ci_caller = CallerIdentity {
            via: vec!["token:ci".into()],
            ..CallerIdentity::default()
        };

        let cases = [
            (
                caller_anon(),
                PolicyInput {
                    action: "http:GET".into(),
                    resources: vec!["/v1/orders/42".into()],
                    attrs: BTreeMap::new(),
                },
            ),
            (
                caller_anon(),
                PolicyInput {
                    action: "http:GET".into(),
                    resources: vec!["/health".into()],
                    attrs: BTreeMap::new(),
                },
            ),
            (
                caller_anon(),
                PolicyInput {
                    action: "http:DELETE".into(),
                    resources: vec!["/v1/orders/42".into()],
                    attrs: BTreeMap::new(),
                },
            ),
            (
                caller_anon(),
                PolicyInput {
                    action: "http:POST".into(),
                    resources: vec!["/v1/refunds".into()],
                    attrs: BTreeMap::from([("http.json.amount".into(), serde_json::json!(250))]),
                },
            ),
            (
                caller_anon(),
                PolicyInput {
                    action: "sql:select".into(),
                    resources: vec!["public.orders".into()],
                    attrs: BTreeMap::new(),
                },
            ),
            (
                caller_anon(),
                PolicyInput {
                    action: "mcp:tools/call".into(),
                    resources: vec!["tool:list_items".into()],
                    attrs: BTreeMap::new(),
                },
            ),
            (
                eng_caller,
                PolicyInput {
                    action: "http:POST".into(),
                    resources: vec!["/v1/admin/sync".into()],
                    attrs: BTreeMap::new(),
                },
            ),
            (
                ci_caller,
                PolicyInput {
                    action: "http:POST".into(),
                    resources: vec!["/v1/refunds".into()],
                    attrs: BTreeMap::from([("http.json.amount".into(), serde_json::json!(250))]),
                },
            ),
        ];

        for (caller, input) in &cases {
            let d1 = compiled_orig.evaluate(caller, input);
            let d2 = compiled_canon.evaluate(caller, input);
            assert_eq!(d1.allowed, d2.allowed, "mismatch on {input:?}");
            assert_eq!(d1.effect, d2.effect, "effect mismatch on {input:?}");
        }

        // Reject invalid shorthands and invalid grant keys during canonicalization.
        let bad_shorthand = SourcePolicy {
            allow: vec!["GET,POST /v1/items".into()],
            ..Default::default()
        };
        assert!(canonicalize_source_policy(&bad_shorthand).is_err());

        let bad_grant = SourcePolicy {
            grants: BTreeMap::from([(
                "invalid:key".into(),
                GrantEntry::Shorthands(vec!["GET /**".into()]),
            )]),
            ..Default::default()
        };
        assert!(canonicalize_source_policy(&bad_grant).is_err());
    }

    #[test]
    fn validator_accepts_valid_arrays_and_source_policies() {
        let array_json = r#"[
            {
                "effect": "allow",
                "actions": ["get", "http:post"],
                "resources": ["/v1/orders/**"],
                "when": { "http.json.amount": { "lte": 500 } }
            }
        ]"#;
        let report = validate_policy_json(array_json, Some("http"));
        assert!(report.valid, "expected valid: {:?}", report.errors);
        assert!(
            report.warnings.is_empty(),
            "warnings: {:?}",
            report.warnings
        );
        let canon = report.canonical.expect("canonical policy");
        assert_eq!(canon.statements[0].actions, vec!["get", "http:post"]);

        let obj_json = r#"{
            "allow": ["get post /v1/**"],
            "deny": ["DELETE /v1/**"],
            "grants": {
                "group:ops": ["POST /v1/jobs"]
            }
        }"#;
        let obj_report = validate_policy_json(obj_json, Some("http"));
        assert!(obj_report.valid, "expected valid: {:?}", obj_report.errors);
        let obj_canon = obj_report.canonical.expect("canonical object policy");
        assert_eq!(obj_canon.statements.len(), 2);
        assert_eq!(
            obj_canon.statements[0].actions,
            vec!["http:GET", "http:POST"]
        );
        assert!(obj_canon.grants.contains_key("group:ops"));
    }

    #[test]
    fn validator_collects_multiple_errors_with_paths_and_hints() {
        let bad_json = r#"[
            {
                "effect": "maybe",
                "action": ["http:GET"],
                "actions": ["http:GET", "bad action"],
                "resources": ["/v1/**/tail"],
                "when": {
                    "caller.ip": { "cidr": "not-a-cidr" },
                    "jwt.role": { "eq_typo": "admin" },
                    "http.header.x": { "regex": "[unclosed" }
                }
            }
        ]"#;
        let report = validate_policy_json(bad_json, Some("http"));
        assert!(!report.valid);
        assert!(report.canonical.is_none());

        let codes: Vec<&str> = report.errors.iter().map(|e| e.code.as_str()).collect();
        assert!(
            codes.contains(&"unknown_field"),
            "errors: {:?}",
            report.errors
        );
        assert!(
            codes.contains(&"invalid_effect"),
            "errors: {:?}",
            report.errors
        );
        assert!(
            codes.contains(&"invalid_action"),
            "errors: {:?}",
            report.errors
        );
        assert!(
            codes.contains(&"invalid_resource"),
            "errors: {:?}",
            report.errors
        );
        assert!(
            codes.contains(&"invalid_condition"),
            "errors: {:?}",
            report.errors
        );
        assert!(
            codes.contains(&"invalid_condition_operator"),
            "errors: {:?}",
            report.errors
        );

        let unknown = report
            .errors
            .iter()
            .find(|e| e.code == "unknown_field")
            .unwrap();
        assert_eq!(unknown.path, "statements[0].action");
        assert!(unknown.message.contains("actions"));

        let syntax = validate_policy_json("{not json", None);
        assert!(!syntax.valid);
        assert_eq!(syntax.errors[0].code, "json_syntax");
        assert_eq!(syntax.errors[0].path, "$");
    }

    #[test]
    fn validator_emits_semantic_warnings_without_failing() {
        let json = r#"[
            {
                "effect": "deny",
                "actions": ["http:DELETE"],
                "resources": ["/v1/**"]
            },
            {
                "effect": "allow",
                "actions": ["http:DELETE"],
                "resources": ["/v1/orders/*"]
            },
            {
                "effect": "allow",
                "actions": ["sql:select"],
                "resources": ["public.*"],
                "when": { "jwt.env": { "in": [] } }
            },
            {
                "effect": "allow",
                "actions": ["http:*"],
                "resources": ["/**"]
            },
            {
                "effect": "allow",
                "actions": ["http:GET"],
                "resources": ["public_missing_slash"]
            }
        ]"#;
        let report = validate_policy_json(json, Some("http"));
        assert!(
            report.valid,
            "warnings must not fail validation: {:?}",
            report.errors
        );
        let warn_codes: Vec<&str> = report.warnings.iter().map(|w| w.code.as_str()).collect();
        assert!(
            warn_codes.contains(&"shadowed_allow"),
            "warnings: {:?}",
            report.warnings
        );
        assert!(
            warn_codes.contains(&"protocol_mismatch"),
            "warnings: {:?}",
            report.warnings
        );
        assert!(
            warn_codes.contains(&"empty_in_condition"),
            "warnings: {:?}",
            report.warnings
        );
        assert!(
            warn_codes.contains(&"overly_broad_allow"),
            "warnings: {:?}",
            report.warnings
        );
        assert!(
            warn_codes.contains(&"http_resource_missing_slash"),
            "warnings: {:?}",
            report.warnings
        );
    }

    #[test]
    fn validate_source_policy_agrees_with_compile_on_invalid_input() {
        let invalid = SourcePolicy {
            allow: vec!["GET,POST /v1/items".into()],
            grants: BTreeMap::from([(
                "bad:key".into(),
                GrantEntry::Shorthands(vec!["GET /**".into()]),
            )]),
            ..Default::default()
        };
        assert!(CompiledPolicy::compile(&invalid).is_err());
        let report = validate_source_policy(&invalid, Some("http"));
        assert!(!report.valid);
        assert!(report.errors.len() >= 2);
    }

    #[test]
    fn file_path_policies_support_globs_spaces_deny_and_multi_resource_move() {
        let policy = SourcePolicy {
            statements: vec![
                PolicyStatement {
                    id: Some("allow-outbound-csv".into()),
                    description: None,
                    effect: PolicyEffect::Allow,
                    actions: vec!["file:list".into(), "file:stat".into(), "file:read".into()],
                    resources: vec!["/outbound/*.csv".into(), "/outbound/**".into()],
                    when: BTreeMap::new(),
                },
                PolicyStatement {
                    id: Some("deny-payroll".into()),
                    description: None,
                    effect: PolicyEffect::Deny,
                    actions: vec!["file:*".into()],
                    resources: vec!["/outbound/payroll/**".into()],
                    when: BTreeMap::new(),
                },
                PolicyStatement {
                    id: Some("allow-archive-move".into()),
                    description: None,
                    effect: PolicyEffect::Allow,
                    actions: vec!["file:move".into()],
                    resources: vec!["/outbound/**".into(), "/archive/**".into()],
                    when: BTreeMap::new(),
                },
            ],
            ..Default::default()
        };
        let compiled = CompiledPolicy::compile(&policy).expect("file policy should compile");
        let caller = CallerIdentity::default();

        // Spaces and glob extension match
        assert!(
            compiled
                .evaluate(
                    &caller,
                    &PolicyInput {
                        action: "file:read".into(),
                        resources: vec!["/outbound/daily shipments.csv".into()],
                        attrs: BTreeMap::new(),
                    },
                )
                .allowed
        );

        // Explicit deny beats broader allow
        assert!(
            !compiled
                .evaluate(
                    &caller,
                    &PolicyInput {
                        action: "file:read".into(),
                        resources: vec!["/outbound/payroll/2026-12.csv".into()],
                        attrs: BTreeMap::new(),
                    },
                )
                .allowed
        );

        // Multi-resource move requires both endpoints allowed and neither denied
        assert!(
            compiled
                .evaluate(
                    &caller,
                    &PolicyInput {
                        action: "file:move".into(),
                        resources: vec![
                            "/outbound/shipments.csv".into(),
                            "/archive/shipments.csv".into(),
                        ],
                        attrs: BTreeMap::new(),
                    },
                )
                .allowed
        );
        assert!(
            !compiled
                .evaluate(
                    &caller,
                    &PolicyInput {
                        action: "file:move".into(),
                        resources: vec![
                            "/outbound/shipments.csv".into(),
                            "/other/shipments.csv".into(),
                        ],
                        attrs: BTreeMap::new(),
                    },
                )
                .allowed
        );

        // Validation flags invalid traversal patterns and warns on missing leading slash
        let bad = SourcePolicy {
            statements: vec![PolicyStatement {
                id: None,
                description: None,
                effect: PolicyEffect::Allow,
                actions: vec!["file:read".into()],
                resources: vec!["/outbound/../secret".into()],
                when: BTreeMap::new(),
            }],
            ..Default::default()
        };
        let report = validate_source_policy(&bad, Some("file"));
        assert!(!report.valid);
        assert!(report.errors.iter().any(|d| d.code == "invalid_resource"));

        let missing_slash = SourcePolicy {
            statements: vec![PolicyStatement {
                id: None,
                description: None,
                effect: PolicyEffect::Allow,
                actions: vec!["file:read".into()],
                resources: vec!["outbound/**".into()],
                when: BTreeMap::new(),
            }],
            ..Default::default()
        };
        let warn_report = validate_source_policy(&missing_slash, Some("file"));
        assert!(warn_report.valid);
        assert!(
            warn_report
                .warnings
                .iter()
                .any(|d| d.code == "file_resource_missing_slash"),
            "warnings: {:?}",
            warn_report.warnings
        );
    }
}
