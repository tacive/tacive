//! Protocol-agnostic Mini-IAM source policy types.
//!
//! Translates every protocol's calls (HTTP, SQL, MCP, sidecar, custom) into
//! `{ action, resources, attrs }` and evaluates them as:
//! `Explicit Deny > Explicit Allow > Default Deny`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Whether matching a statement allows or blocks a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyEffect {
    Allow,
    Deny,
}

/// Attribute comparator evaluated inside a [`PolicyStatement::when`] map.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConditionOp {
    Eq(serde_json::Value),
    Neq(serde_json::Value),
    In(Vec<serde_json::Value>),
    Prefix(String),
    Glob(String),
    Regex(String),
    Lt(f64),
    Lte(f64),
    Gt(f64),
    Gte(f64),
    Cidr(String),
    Exists(bool),
}

/// One Mini-IAM policy rule applicable to any protocol.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyStatement {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub effect: PolicyEffect,
    #[serde(default)]
    pub actions: Vec<String>,
    #[serde(default)]
    pub resources: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub when: BTreeMap<String, ConditionOp>,
}

/// Legacy HTTP allow-list rule shape (`{ methods, path }`), supported for smooth
/// migration from v2 configs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LegacyPolicyRule {
    pub methods: Vec<String>,
    pub path: String,
}

/// Grant rule set stored per principal (`group:*`, `user:*`, `token:*`, `connector:*`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum GrantEntry {
    Statements(Vec<PolicyStatement>),
    LegacyRules(Vec<LegacyPolicyRule>),
    Shorthands(Vec<String>),
}

/// Per-source policy configuration.
///
/// Accepts full [`PolicyStatement`]s, compact `allow` / `deny` shorthand lines
/// (`"GET HEAD /v1/**"` or `"sql:select public.*"`), and legacy `rules`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SourcePolicy {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub statements: Vec<PolicyStatement>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deny: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<LegacyPolicyRule>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub grants: BTreeMap<String, GrantEntry>,
}

/// Normalized policy evaluation input produced by each protocol [`Handler`](crate::Handler).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PolicyInput {
    pub action: String,
    #[serde(default)]
    pub resources: Vec<String>,
    #[serde(default)]
    pub attrs: BTreeMap<String, serde_json::Value>,
}

/// Structured evaluation decision powering runtime enforcement, access logs,
/// and the `POST /__admin/sources/{id}/policy/explain` simulator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyDecision {
    pub allowed: bool,
    pub effect: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matched_statement_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matched_description: Option<String>,
    pub reason: String,
}
