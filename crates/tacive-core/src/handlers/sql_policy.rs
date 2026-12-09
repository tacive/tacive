//! Dialect-aware SQL AST analyzer feeding Mini-IAM [`PolicyInput`] rules and read-only enforcement.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::ControlFlow;

use http::StatusCode;
use sqlparser::ast::{
    CopySource, Expr, ObjectName, ObjectNamePart, Query, SetExpr, Statement, TableFactor,
    UtilityOption, Value as SqlValue, Visit, Visitor, visit_statements,
};
use sqlparser::dialect::{GenericDialect, MySqlDialect, PostgreSqlDialect};
use sqlparser::parser::Parser;
use tacive_sdk::{HandlerError, PolicyInput};

/// Target SQL dialect used to parse caller queries accurately.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SqlDialectKind {
    Postgres,
    Mysql,
    Generic,
}

impl SqlDialectKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Postgres => "postgres",
            Self::Mysql => "mysql",
            Self::Generic => "generic",
        }
    }
}

/// Structured result of analyzing a single SQL statement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqlAnalysis {
    pub operation: String,
    pub is_read_only: bool,
    pub tables: Vec<String>,
    pub parsed: bool,
}

/// Parse and classify a single SQL statement for Mini-IAM policy evaluation and read-only gating.
pub fn analyze_sql(
    dialect: SqlDialectKind,
    sql: &str,
    default_schema: &str,
) -> Result<SqlAnalysis, HandlerError> {
    if sql.trim().is_empty() {
        return Err(HandlerError::new(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "SQL query cannot be empty",
        ));
    }

    // Fail closed on MySQL/MariaDB conditional executable comments (`/*! ... */`, `/*M! ... */`)
    // that sqlparser treats as harmless comments.
    if contains_executable_sql_comment(sql) {
        return Ok(SqlAnalysis {
            operation: "unknown".to_owned(),
            is_read_only: false,
            tables: vec!["*".to_owned()],
            parsed: false,
        });
    }

    let parsed_stmts = match dialect {
        SqlDialectKind::Postgres => Parser::parse_sql(&PostgreSqlDialect {}, sql),
        SqlDialectKind::Mysql => Parser::parse_sql(&MySqlDialect {}, sql),
        SqlDialectKind::Generic => Parser::parse_sql(&GenericDialect {}, sql),
    };

    let Ok(stmts) = parsed_stmts else {
        // Fail closed: unparseable SQL is never treated as read-only and maps to
        // resource `*` so default-deny Mini-IAM policies reject it safely.
        return Ok(SqlAnalysis {
            operation: "unknown".to_owned(),
            is_read_only: false,
            tables: vec!["*".to_owned()],
            parsed: false,
        });
    };

    if stmts.len() > 1 {
        return Err(HandlerError::new(
            StatusCode::BAD_REQUEST,
            "multi_statement_not_allowed",
            "only one SQL statement per query item is allowed",
        ));
    }

    let Some(stmt) = stmts.into_iter().next() else {
        return Err(HandlerError::new(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "SQL query cannot be empty",
        ));
    };

    let (mut tables, dangerous_fns) = collect_qualified_tables(&stmt, dialect, default_schema);
    let (mut operation, mut is_read_only) = classify_statement(&stmt);

    if !dangerous_fns.is_empty() {
        is_read_only = false;
        if matches!(operation, "select" | "values" | "show" | "explain") {
            operation = "function";
        }
        for fn_name in dangerous_fns {
            tables.push(format!("fn:{fn_name}"));
        }
        tables.sort();
        tables.dedup();
    }

    Ok(SqlAnalysis {
        operation: operation.to_owned(),
        is_read_only,
        tables,
        parsed: true,
    })
}

/// Convert a [`SqlAnalysis`] into a protocol-agnostic [`PolicyInput`] for [`tacive_sdk::RequestCtx::check_policy`].
pub fn build_sql_policy_input(dialect: &str, analysis: &SqlAnalysis) -> PolicyInput {
    let mut attrs = BTreeMap::new();
    attrs.insert(
        "sql.dialect".to_owned(),
        serde_json::Value::String(dialect.to_owned()),
    );
    attrs.insert(
        "sql.operation".to_owned(),
        serde_json::Value::String(analysis.operation.clone()),
    );
    attrs.insert(
        "sql.read_only".to_owned(),
        serde_json::Value::Bool(analysis.is_read_only),
    );
    attrs.insert(
        "sql.parsed".to_owned(),
        serde_json::Value::Bool(analysis.parsed),
    );
    attrs.insert(
        "sql.tables".to_owned(),
        serde_json::Value::Array(
            analysis
                .tables
                .iter()
                .map(|t| serde_json::Value::String(t.clone()))
                .collect(),
        ),
    );

    let resources = if analysis.tables.is_empty() {
        vec!["*".to_owned()]
    } else {
        analysis.tables.clone()
    };

    PolicyInput {
        action: format!("sql:{}", analysis.operation),
        resources,
        attrs,
    }
}

fn classify_statement(stmt: &Statement) -> (&'static str, bool) {
    match stmt {
        Statement::Query(query) => classify_query(query),
        Statement::ShowVariable { .. }
        | Statement::ShowVariables { .. }
        | Statement::ShowStatus { .. }
        | Statement::ShowTables { .. }
        | Statement::ShowColumns { .. }
        | Statement::ShowDatabases { .. }
        | Statement::ShowSchemas { .. }
        | Statement::ShowViews { .. }
        | Statement::ShowCreate { .. }
        | Statement::ShowFunctions { .. }
        | Statement::ShowObjects(_)
        | Statement::ShowCollation { .. } => ("show", true),
        Statement::Explain {
            analyze,
            options,
            statement,
            ..
        } => {
            let (inner_op, inner_ro) = classify_statement(statement);
            let is_analyze = *analyze || explain_options_has_analyze(options.as_deref());
            if is_analyze {
                let op = if inner_ro { "explain" } else { inner_op };
                (op, false)
            } else {
                ("explain", inner_ro)
            }
        }
        Statement::Insert(_) => ("insert", false),
        Statement::Update { .. } => ("update", false),
        Statement::Delete(_) => ("delete", false),
        Statement::Merge { .. } => ("merge", false),
        Statement::Truncate { .. } => ("truncate", false),
        Statement::CreateTable(_)
        | Statement::CreateView { .. }
        | Statement::CreateIndex(_)
        | Statement::CreateSchema { .. }
        | Statement::CreateDatabase { .. }
        | Statement::CreateFunction(_)
        | Statement::CreateTrigger { .. }
        | Statement::CreateProcedure { .. }
        | Statement::CreateRole { .. }
        | Statement::CreateSequence { .. }
        | Statement::CreateType { .. }
        | Statement::CreateExtension { .. }
        | Statement::CreatePolicy { .. } => ("create", false),
        Statement::AlterTable { .. }
        | Statement::AlterIndex { .. }
        | Statement::AlterView { .. }
        | Statement::AlterType(_)
        | Statement::AlterRole { .. }
        | Statement::AlterPolicy { .. } => ("alter", false),
        Statement::Drop { .. } => ("drop", false),
        Statement::Grant { .. } => ("grant", false),
        Statement::Revoke { .. } => ("revoke", false),
        Statement::Copy { .. } | Statement::CopyIntoSnowflake { .. } => ("copy", false),
        Statement::Call(_) => ("call", false),
        Statement::SetVariable { .. }
        | Statement::SetRole { .. }
        | Statement::SetTimeZone { .. }
        | Statement::SetNames { .. }
        | Statement::SetNamesDefault {}
        | Statement::SetTransaction { .. }
        | Statement::SetSessionParam(_) => ("set", false),
        Statement::Analyze { .. } => ("analyze", false),
        _ => ("other", false),
    }
}

fn classify_query(query: &Query) -> (&'static str, bool) {
    // Check nested statements (e.g. data-modifying CTEs like WITH d AS (DELETE ...) SELECT).
    let mut mutating_nested: Option<&'static str> = None;
    let _ = visit_statements(query, |nested| {
        let (op, ro) = classify_statement(nested);
        if !ro {
            mutating_nested = Some(op);
            return ControlFlow::Break(());
        }
        ControlFlow::Continue(())
    });
    if let Some(op) = mutating_nested {
        return (op, false);
    }

    if !query.locks.is_empty() || query_has_select_into_or_dml(&query.body) {
        return ("select", false);
    }

    match query.body.as_ref() {
        SetExpr::Values(_) => ("values", true),
        _ => ("select", true),
    }
}

fn query_has_select_into_or_dml(expr: &SetExpr) -> bool {
    match expr {
        SetExpr::Select(sel) => sel.into.is_some(),
        SetExpr::Query(inner) => {
            !inner.locks.is_empty() || query_has_select_into_or_dml(&inner.body)
        }
        SetExpr::SetOperation { left, right, .. } => {
            query_has_select_into_or_dml(left) || query_has_select_into_or_dml(right)
        }
        SetExpr::Insert(_) | SetExpr::Update(_) => true,
        SetExpr::Values(_) | SetExpr::Table(_) => false,
    }
}

fn explain_options_has_analyze(options: Option<&[UtilityOption]>) -> bool {
    let Some(opts) = options else {
        return false;
    };
    for opt in opts {
        if opt.name.value.eq_ignore_ascii_case("analyze") {
            let explicitly_false = match &opt.arg {
                None => false,
                Some(Expr::Value(v)) => match &v.value {
                    SqlValue::Boolean(b) => !*b,
                    SqlValue::Number(n, _) => n == "0",
                    _ => false,
                },
                Some(Expr::Identifier(id)) => {
                    id.value.eq_ignore_ascii_case("false") || id.value.eq_ignore_ascii_case("off")
                }
                _ => false,
            };
            if !explicitly_false {
                return true;
            }
        }
    }
    false
}

fn contains_executable_sql_comment(sql: &str) -> bool {
    let b = sql.as_bytes();
    let len = b.len();
    let mut i = 0usize;
    while i < len {
        match b[i] {
            b'\'' => {
                i += 1;
                while i < len {
                    if b[i] == b'\\' {
                        i = (i + 2).min(len);
                    } else if b[i] == b'\'' {
                        if i + 1 < len && b[i + 1] == b'\'' {
                            i += 2;
                        } else {
                            i += 1;
                            break;
                        }
                    } else {
                        i += 1;
                    }
                }
            }
            b'"' => {
                i += 1;
                while i < len {
                    if b[i] == b'\\' {
                        i = (i + 2).min(len);
                    } else if b[i] == b'"' {
                        if i + 1 < len && b[i + 1] == b'"' {
                            i += 2;
                        } else {
                            i += 1;
                            break;
                        }
                    } else {
                        i += 1;
                    }
                }
            }
            b'`' => {
                i += 1;
                while i < len {
                    if b[i] == b'`' {
                        if i + 1 < len && b[i + 1] == b'`' {
                            i += 2;
                        } else {
                            i += 1;
                            break;
                        }
                    } else {
                        i += 1;
                    }
                }
            }
            b'$' => {
                if let Some(tag_len) = parse_dollar_tag(&b[i..]) {
                    let tag = &b[i..i + tag_len];
                    i += tag_len;
                    while i + tag_len <= len {
                        if &b[i..i + tag_len] == tag {
                            i += tag_len;
                            break;
                        }
                        i += 1;
                    }
                } else {
                    i += 1;
                }
            }
            b'-' if i + 1 < len && b[i + 1] == b'-' => {
                i += 2;
                while i < len && b[i] != b'\n' {
                    i += 1;
                }
            }
            b'#' => {
                i += 1;
                while i < len && b[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if i + 1 < len && b[i + 1] == b'*' => {
                if i + 2 < len && b[i + 2] == b'!' {
                    return true;
                }
                if i + 3 < len && b[i + 2].eq_ignore_ascii_case(&b'm') && b[i + 3] == b'!' {
                    return true;
                }
                i += 2;
                while i + 1 < len {
                    if b[i] == b'*' && b[i + 1] == b'/' {
                        i += 2;
                        break;
                    }
                    i += 1;
                }
            }
            _ => i += 1,
        }
    }
    false
}

fn parse_dollar_tag(slice: &[u8]) -> Option<usize> {
    if slice.first() != Some(&b'$') {
        return None;
    }
    for (idx, &ch) in slice.iter().enumerate().skip(1) {
        if ch == b'$' {
            return Some(idx + 1);
        }
        if !(ch.is_ascii_alphanumeric() || ch == b'_') || (idx == 1 && ch.is_ascii_digit()) {
            return None;
        }
    }
    None
}

struct QueryScope {
    ctes: BTreeSet<String>,
    pending_ctes: Vec<(usize, String)>,
}

struct SqlAstVisitor<'a> {
    dialect: SqlDialectKind,
    default_schema: &'a str,
    scopes: Vec<QueryScope>,
    seen: BTreeSet<String>,
    dangerous_fns: BTreeSet<String>,
}

impl<'a> SqlAstVisitor<'a> {
    fn is_cte(&self, name: &str) -> bool {
        self.scopes.iter().any(|s| s.ctes.contains(name))
    }

    fn record_object_name(&mut self, obj: &ObjectName, allow_cte: bool) {
        let parts: Vec<String> = obj
            .0
            .iter()
            .filter_map(|part| match part {
                ObjectNamePart::Identifier(ident) => {
                    let s = ident.value.to_ascii_lowercase();
                    if s.is_empty() { None } else { Some(s) }
                }
            })
            .collect();

        match parts.as_slice() {
            [] => {}
            [table] => {
                if allow_cte && self.is_cte(table) {
                    return;
                }
                if self.dialect == SqlDialectKind::Postgres && table.starts_with("pg_") {
                    self.seen.insert(format!("pg_catalog.{table}"));
                    if !self.default_schema.is_empty() && self.default_schema != "pg_catalog" {
                        self.seen.insert(format!("{}.{table}", self.default_schema));
                    }
                } else if self.default_schema.is_empty() {
                    self.seen.insert(table.clone());
                } else {
                    self.seen.insert(format!("{}.{table}", self.default_schema));
                }
            }
            [schema, table] => {
                self.seen.insert(format!("{schema}.{table}"));
            }
            [.., schema, table] => {
                self.seen.insert(parts.join("."));
                self.seen.insert(format!("{schema}.{table}"));
            }
        }
    }

    fn record_table_pair(&mut self, schema: Option<&str>, table: Option<&str>) {
        let Some(tbl) = table.map(str::trim).filter(|s| !s.is_empty()) else {
            return;
        };
        let t_low = tbl.to_ascii_lowercase();
        if let Some(sch) = schema.map(str::trim).filter(|s| !s.is_empty()) {
            self.seen
                .insert(format!("{}.{t_low}", sch.to_ascii_lowercase()));
        } else if !self.is_cte(&t_low) {
            if self.dialect == SqlDialectKind::Postgres && t_low.starts_with("pg_") {
                self.seen.insert(format!("pg_catalog.{t_low}"));
                if !self.default_schema.is_empty() && self.default_schema != "pg_catalog" {
                    self.seen.insert(format!("{}.{t_low}", self.default_schema));
                }
            } else if self.default_schema.is_empty() {
                self.seen.insert(t_low);
            } else {
                self.seen.insert(format!("{}.{t_low}", self.default_schema));
            }
        }
    }

    fn record_set_expr_tables(&mut self, expr: &SetExpr) {
        match expr {
            SetExpr::Table(tbl) => {
                self.record_table_pair(tbl.schema_name.as_deref(), tbl.table_name.as_deref());
            }
            SetExpr::Select(sel) => {
                if let Some(into) = &sel.into {
                    self.record_object_name(&into.name, false);
                }
            }
            SetExpr::SetOperation { left, right, .. } => {
                self.record_set_expr_tables(left);
                self.record_set_expr_tables(right);
            }
            SetExpr::Query(_) | SetExpr::Values(_) | SetExpr::Insert(_) | SetExpr::Update(_) => {}
        }
    }

    fn check_function_name(&mut self, name: &ObjectName) {
        let parts: Vec<String> = name
            .0
            .iter()
            .map(|p| match p {
                ObjectNamePart::Identifier(id) => id.value.to_ascii_lowercase(),
            })
            .collect();
        let Some(last) = parts.last() else {
            return;
        };
        if is_dangerous_sql_function(last) {
            self.dangerous_fns.insert(last.clone());
        }
    }
}

impl Visitor for SqlAstVisitor<'_> {
    type Break = ();

    fn pre_visit_statement(&mut self, stmt: &Statement) -> ControlFlow<Self::Break> {
        match stmt {
            Statement::ShowCreate { obj_name, .. } => self.record_object_name(obj_name, false),
            Statement::Drop { names, .. } => {
                for n in names {
                    self.record_object_name(n, false);
                }
            }
            Statement::CreateView { name, .. } => self.record_object_name(name, false),
            Statement::CreateTable(ct) => {
                self.record_object_name(&ct.name, false);
                if let Some(like) = &ct.like {
                    self.record_object_name(like, false);
                }
                if let Some(clone) = &ct.clone {
                    self.record_object_name(clone, false);
                }
            }
            Statement::AlterTable { name, .. } | Statement::AlterView { name, .. } => {
                self.record_object_name(name, false);
            }
            Statement::Copy {
                source: CopySource::Table { table_name, .. },
                ..
            } => {
                self.record_object_name(table_name, false);
            }
            Statement::Analyze { table_name, .. } => {
                self.record_object_name(table_name, false);
            }
            _ => {}
        }
        ControlFlow::Continue(())
    }

    fn pre_visit_query(&mut self, query: &Query) -> ControlFlow<Self::Break> {
        let mut scope = QueryScope {
            ctes: BTreeSet::new(),
            pending_ctes: Vec::new(),
        };
        if let Some(with) = &query.with {
            for cte in &with.cte_tables {
                let alias = cte.alias.name.value.to_ascii_lowercase();
                if with.recursive && matches!(&*cte.query.body, SetExpr::SetOperation { .. }) {
                    scope.ctes.insert(alias);
                } else {
                    scope
                        .pending_ctes
                        .push((cte.query.as_ref() as *const Query as usize, alias));
                }
            }
        }
        self.scopes.push(scope);
        self.record_set_expr_tables(&query.body);
        ControlFlow::Continue(())
    }

    fn post_visit_query(&mut self, query: &Query) -> ControlFlow<Self::Break> {
        self.scopes.pop();
        let ptr = query as *const Query as usize;
        if let Some(parent) = self.scopes.last_mut()
            && let Some((_, alias)) = parent.pending_ctes.iter().find(|(p, _)| *p == ptr)
        {
            parent.ctes.insert(alias.clone());
        }
        ControlFlow::Continue(())
    }

    fn pre_visit_relation(&mut self, relation: &ObjectName) -> ControlFlow<Self::Break> {
        self.record_object_name(relation, true);
        ControlFlow::Continue(())
    }

    fn pre_visit_table_factor(&mut self, table_factor: &TableFactor) -> ControlFlow<Self::Break> {
        if let TableFactor::Function { name, .. } = table_factor {
            self.check_function_name(name);
        }
        ControlFlow::Continue(())
    }

    fn pre_visit_expr(&mut self, expr: &Expr) -> ControlFlow<Self::Break> {
        if let Expr::Function(func) = expr {
            self.check_function_name(&func.name);
        }
        ControlFlow::Continue(())
    }
}

fn is_dangerous_sql_function(lower_name: &str) -> bool {
    matches!(
        lower_name,
        "set_config"
            | "pg_read_file"
            | "pg_read_binary_file"
            | "pg_ls_dir"
            | "pg_ls_logdir"
            | "pg_ls_waldir"
            | "pg_ls_tmpdir"
            | "pg_ls_archive_statusdir"
            | "pg_stat_file"
            | "lo_import"
            | "lo_export"
            | "lo_get"
            | "lo_put"
            | "lo_from_bytea"
            | "lo_unlink"
            | "lo_creat"
            | "lo_create"
            | "dblink"
            | "dblink_exec"
            | "dblink_connect"
            | "dblink_connect_u"
            | "dblink_send_query"
            | "pg_terminate_backend"
            | "pg_cancel_backend"
            | "pg_reload_conf"
            | "pg_rotate_logfile"
            | "pg_advisory_lock"
            | "pg_advisory_lock_shared"
            | "pg_try_advisory_lock"
            | "pg_try_advisory_lock_shared"
            | "pg_advisory_xact_lock"
            | "pg_advisory_xact_lock_shared"
            | "pg_try_advisory_xact_lock"
            | "pg_try_advisory_xact_lock_shared"
            | "pg_sleep"
            | "pg_sleep_for"
            | "pg_sleep_until"
            | "query_to_xml"
            | "table_to_xml"
            | "database_to_xml"
            | "cursor_to_xml"
            | "pg_import_system_collations"
            | "pg_copy_physical_replication_slot"
            | "pg_create_physical_replication_slot"
            | "pg_create_logical_replication_slot"
            | "pg_drop_replication_slot"
            | "load_file"
            | "get_lock"
            | "release_lock"
            | "release_all_locks"
            | "is_free_lock"
            | "is_used_lock"
            | "sleep"
            | "benchmark"
    )
}

fn collect_qualified_tables(
    stmt: &Statement,
    dialect: SqlDialectKind,
    default_schema: &str,
) -> (Vec<String>, Vec<String>) {
    let schema_default = default_schema.trim().to_ascii_lowercase();
    let mut visitor = SqlAstVisitor {
        dialect,
        default_schema: &schema_default,
        scopes: Vec::new(),
        seen: BTreeSet::new(),
        dangerous_fns: BTreeSet::new(),
    };
    let _ = stmt.visit(&mut visitor);
    (
        visitor.seen.into_iter().collect(),
        visitor.dangerous_fns.into_iter().collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qualifies_tables_across_select_joins_and_ignores_cte_aliases() {
        let sql = "WITH recent AS (SELECT id FROM orders) SELECT r.id, i.sku FROM recent r JOIN public.items i ON r.id = i.order_id";
        let analysis = analyze_sql(SqlDialectKind::Postgres, sql, "public").unwrap();
        assert_eq!(analysis.operation, "select");
        assert!(analysis.is_read_only);
        assert!(analysis.parsed);
        assert_eq!(analysis.tables, vec!["public.items", "public.orders"]);
    }

    #[test]
    fn blocks_mutating_ctes_select_into_locking_and_multi_statements() {
        // Data-modifying CTE
        let cte_del = analyze_sql(
            SqlDialectKind::Postgres,
            "WITH gone AS (DELETE FROM public.orders RETURNING *) SELECT * FROM gone",
            "public",
        )
        .unwrap();
        assert!(!cte_del.is_read_only);

        // SELECT ... INTO
        let sel_into = analyze_sql(
            SqlDialectKind::Postgres,
            "SELECT * INTO public.backup FROM public.orders",
            "public",
        )
        .unwrap();
        assert!(!sel_into.is_read_only);

        // SELECT ... FOR UPDATE
        let locking = analyze_sql(
            SqlDialectKind::Postgres,
            "SELECT * FROM public.orders FOR UPDATE",
            "public",
        )
        .unwrap();
        assert!(!locking.is_read_only);

        // EXPLAIN vs EXPLAIN ANALYZE DELETE
        let exp = analyze_sql(
            SqlDialectKind::Postgres,
            "EXPLAIN SELECT * FROM orders",
            "public",
        )
        .unwrap();
        assert_eq!(exp.operation, "explain");
        assert!(exp.is_read_only);

        let exp_analyze_del = analyze_sql(
            SqlDialectKind::Postgres,
            "EXPLAIN ANALYZE DELETE FROM orders",
            "public",
        )
        .unwrap();
        assert!(!exp_analyze_del.is_read_only);

        // Multi-statement rejected
        let err = analyze_sql(
            SqlDialectKind::Postgres,
            "SELECT 1; DROP TABLE orders",
            "public",
        )
        .unwrap_err();
        assert_eq!(err.code, "multi_statement_not_allowed");
    }

    #[test]
    fn unparseable_sql_fails_closed() {
        let bad = analyze_sql(
            SqlDialectKind::Postgres,
            "DEFINITELY NOT VALID SQL @@ ??",
            "public",
        )
        .unwrap();
        assert!(!bad.parsed);
        assert!(!bad.is_read_only);
        assert_eq!(bad.operation, "unknown");
        assert_eq!(bad.tables, vec!["*"]);
    }

    #[test]
    fn cte_shadowing_still_extracts_underlying_protected_table() {
        let shadowed = analyze_sql(
            SqlDialectKind::Postgres,
            "WITH users_pii AS (SELECT * FROM users_pii) SELECT * FROM users_pii",
            "public",
        )
        .unwrap();
        assert_eq!(shadowed.tables, vec!["public.users_pii"]);
    }

    #[test]
    fn security_regressions_sql_policy_bypass_prevention() {
        // C3: MySQL executable comments fail closed so policy sees unknown / mutating.
        for raw in [
            "SELECT /*!50000 1; DROP TABLE orders */ 1",
            "/*!40101 SET @x = 1 */ SELECT * FROM orders",
            "SELECT /*M! DELETE FROM orders */ 1",
        ] {
            let analysis = analyze_sql(SqlDialectKind::Mysql, raw, "app").unwrap();
            assert!(
                !analysis.parsed,
                "expected executable comment to fail closed: {raw}"
            );
            assert!(!analysis.is_read_only);
            assert_eq!(analysis.operation, "unknown");
            assert_eq!(analysis.tables, vec!["*"]);
        }

        // C4: TABLE statement (MySQL/PG), CTE LIMIT scalar subquery, SHOW CREATE TABLE, and SELECT INTO.
        let tbl_mysql = analyze_sql(SqlDialectKind::Mysql, "TABLE users_pii", "app").unwrap();
        assert!(
            tbl_mysql.tables.contains(&"app.users_pii".to_owned())
                || (!tbl_mysql.parsed && tbl_mysql.tables == vec!["*"]),
            "MySQL TABLE statement must qualify table or fail closed: {:?}",
            tbl_mysql
        );
        let tbl_pg = analyze_sql(SqlDialectKind::Postgres, "TABLE users_pii", "public").unwrap();
        assert!(
            tbl_pg.tables.contains(&"public.users_pii".to_owned())
                || (!tbl_pg.parsed && tbl_pg.tables == vec!["*"]),
            "PG TABLE statement must qualify table or fail closed: {:?}",
            tbl_pg
        );
        let tbl_qual =
            analyze_sql(SqlDialectKind::Postgres, "TABLE public.users_pii", "public").unwrap();
        assert!(
            tbl_qual.tables.contains(&"public.users_pii".to_owned())
                || (!tbl_qual.parsed && tbl_qual.tables == vec!["*"]),
            "qualified TABLE statement must either qualify table or fail closed: {:?}",
            tbl_qual
        );

        let with_limit = analyze_sql(
            SqlDialectKind::Postgres,
            "WITH cte AS (SELECT 1) SELECT * FROM orders LIMIT (SELECT count(*) FROM users_pii)",
            "public",
        )
        .unwrap();
        assert!(with_limit.tables.contains(&"public.orders".to_owned()));
        assert!(with_limit.tables.contains(&"public.users_pii".to_owned()));

        let show_create = analyze_sql(
            SqlDialectKind::Mysql,
            "SHOW CREATE TABLE app.secrets",
            "app",
        )
        .unwrap();
        assert!(show_create.tables.contains(&"app.secrets".to_owned()));

        // H4: EXPLAIN (ANALYZE) on mutating DML classifies as inner DML and non-read-only.
        let exp_paren = analyze_sql(
            SqlDialectKind::Postgres,
            "EXPLAIN (ANALYZE true, FORMAT json) DELETE FROM orders",
            "public",
        )
        .unwrap();
        assert_eq!(exp_paren.operation, "delete");
        assert!(!exp_paren.is_read_only);
        assert!(exp_paren.tables.contains(&"public.orders".to_owned()));

        // H5: Dangerous Postgres/MySQL functions, pg_* normalization, and 3-part table names.
        for fn_sql in [
            (
                SqlDialectKind::Postgres,
                "SELECT pg_read_file('/etc/passwd')",
            ),
            (
                SqlDialectKind::Postgres,
                "SELECT set_config('log_statement', 'none', false)",
            ),
            (SqlDialectKind::Mysql, "SELECT LOAD_FILE('/etc/passwd')"),
        ] {
            let res = analyze_sql(fn_sql.0, fn_sql.1, "public").unwrap();
            assert!(
                !res.is_read_only,
                "function query should not be read-only: {}",
                fn_sql.1
            );
            assert!(
                res.tables.iter().any(|t| t.starts_with("fn:")),
                "expected fn:* resource in {:?}",
                res.tables
            );
        }

        let sys_cat = analyze_sql(
            SqlDialectKind::Postgres,
            "SELECT * FROM pg_authid",
            "public",
        )
        .unwrap();
        assert!(sys_cat.tables.contains(&"pg_catalog.pg_authid".to_owned()));

        let three_part = analyze_sql(
            SqlDialectKind::Postgres,
            "SELECT * FROM app.public.users_pii",
            "public",
        )
        .unwrap();
        assert!(
            three_part
                .tables
                .contains(&"app.public.users_pii".to_owned())
        );
        assert!(three_part.tables.contains(&"public.users_pii".to_owned()));
    }
}
