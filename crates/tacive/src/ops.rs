//! `tacive status` and `tacive logs`: quick local/self-hosted runtime inspection
//! against `/__admin/*`.

use clap::Args;
use serde_json::{Value, json};

use crate::admin_client::AdminClient;
use crate::term::TermStyle;

const MAX_STATUS_SOURCES: usize = 25;

#[derive(Args, Debug, Clone)]
pub struct StatusArgs {
    /// Running tacive gateway URL (defaults to `TACIVE_URL` or `http://127.0.0.1:8080`).
    #[arg(long)]
    pub url: Option<String>,
    /// Admin bearer token (defaults to `TACIVE_ADMIN_TOKEN`).
    #[arg(long)]
    pub admin_token: Option<String>,
    /// Output combined health and source snapshot JSON.
    #[arg(long)]
    pub json: bool,
}

#[cfg(feature = "tui")]
impl StatusArgs {
    pub fn default_for_cli() -> Self {
        Self {
            url: None,
            admin_token: None,
            json: false,
        }
    }
}

#[derive(Args, Debug, Clone)]
pub struct LogsArgs {
    /// Running tacive gateway URL (defaults to `TACIVE_URL` or `http://127.0.0.1:8080`).
    #[arg(long)]
    pub url: Option<String>,
    /// Admin bearer token (defaults to `TACIVE_ADMIN_TOKEN`).
    #[arg(long)]
    pub admin_token: Option<String>,
    /// Filter by source ID.
    #[arg(short, long)]
    pub source: Option<String>,
    /// Filter by HTTP status code or class (`2xx`, `4xx`, `5xx`, `403`).
    #[arg(long)]
    pub status: Option<String>,
    /// Filter by HTTP method (`GET`, `POST`, etc.).
    #[arg(long)]
    pub method: Option<String>,
    /// Filter by error code (e.g. `policy_denied`).
    #[arg(long)]
    pub error: Option<String>,
    /// Substring search across path, subject, token ID, or error.
    #[arg(short, long)]
    pub q: Option<String>,
    /// Maximum number of log entries to return (1..=500).
    #[arg(short, long, default_value_t = 50)]
    pub limit: usize,
    /// Output raw JSON entries.
    #[arg(long)]
    pub json: bool,
}

#[cfg(feature = "tui")]
impl LogsArgs {
    pub fn default_for_cli() -> Self {
        Self {
            url: None,
            admin_token: None,
            source: None,
            status: None,
            method: None,
            error: None,
            q: None,
            limit: 50,
            json: false,
        }
    }
}

pub async fn run_status(args: StatusArgs) -> anyhow::Result<()> {
    let admin = AdminClient::from_args(args.url.as_deref(), args.admin_token.as_deref())?;
    let report = fetch_status(&admin).await?;

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }

    print_status_report(&report, admin.base_url());
    Ok(())
}

pub async fn fetch_status(admin: &AdminClient) -> anyhow::Result<Value> {
    let health = admin.get_json("/__admin/health").await?;
    let sources_resp = admin.get_json("/__admin/sources").await?;
    let source_ids: Vec<String> = sources_resp["sources"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();

    let mut snapshots = Vec::new();
    for id in source_ids.iter().take(MAX_STATUS_SOURCES) {
        if let Ok(detail) = admin.get_json(&format!("/__admin/sources/{id}")).await {
            snapshots.push(detail);
        }
    }

    Ok(json!({
        "health": health,
        "totalSources": source_ids.len(),
        "sources": snapshots,
    }))
}

fn print_status_report(report: &Value, base_url: &str) {
    let s = TermStyle::for_stdout();
    let health = &report["health"];
    let version = health["version"].as_str().unwrap_or("unknown");
    let resolver = health["resolver"].as_str().unwrap_or("unknown");
    let sources_count = health["sources"].as_u64().unwrap_or(0);
    let sidecars_count = health["sidecars"].as_u64().unwrap_or(0);
    let capacity_count = health["capacityGroups"].as_u64().unwrap_or(0);
    let log_persistence = health["logPersistence"].as_bool().unwrap_or(false);
    let mcp_enabled = health.get("mcp").is_some_and(|m| !m.is_null());

    println!();
    println!(
        "{}",
        s.header(
            &format!("tacive status (v{version})"),
            &s.status_on("healthy")
        )
    );
    println!();
    println!("{}", s.kv("Gateway", &s.underline_cyan(base_url)));
    println!("{}", s.kv("Resolver", resolver));
    println!(
        "{}",
        s.kv(
            "MCP",
            &if mcp_enabled {
                s.status_on("enabled (/mcp)")
            } else {
                s.status_off("disabled")
            }
        )
    );
    println!(
        "{}",
        s.kv(
            "Logs",
            if log_persistence {
                "persisted (JSONL)"
            } else {
                "in-memory ring"
            }
        )
    );
    println!(
        "{}",
        s.kv(
            "Totals",
            &format!("{sources_count} sources · {sidecars_count} sidecars · {capacity_count} capacity groups")
        )
    );

    if let Some(items) = report["sources"].as_array()
        && !items.is_empty()
    {
        println!();
        println!(
            "  {}",
            s.dim(&format!(
                "{:<20} {:<10} {:<10} {:<10} {}",
                "SOURCE", "ACTIVE", "LIMIT", "QUEUE", "THROTTLE 429"
            ))
        );
        println!("  {}", s.rule(68));
        for item in items {
            let id = item["sourceId"].as_str().unwrap_or("-");
            let snap = &item["snapshot"];
            let active = snap["active"].as_u64().unwrap_or(0);
            let limit = snap["effectiveLimit"].as_u64().unwrap_or(0);
            let queue = snap["queueDepth"].as_u64().unwrap_or(0);
            let throttles = snap["throttle429"].as_u64().unwrap_or(0);
            println!(
                "  {} {:<10} {:<10} {:<10} {}",
                s.bold(&format!("{id:<20}")),
                active,
                limit,
                queue,
                throttles
            );
        }
        let total = report["totalSources"]
            .as_u64()
            .unwrap_or(items.len() as u64);
        if total as usize > items.len() {
            println!(
                "  {}",
                s.dim(&format!(
                    "... showing first {} of {total} sources",
                    items.len()
                ))
            );
        }
    }
    println!();
}

pub async fn run_logs(args: LogsArgs) -> anyhow::Result<()> {
    let admin = AdminClient::from_args(args.url.as_deref(), args.admin_token.as_deref())?;
    let resp = fetch_logs(&admin, &args).await?;

    if args.json {
        println!("{}", serde_json::to_string_pretty(&resp)?);
        return Ok(());
    }

    print_logs(&resp);
    Ok(())
}

pub async fn fetch_logs(admin: &AdminClient, args: &LogsArgs) -> anyhow::Result<Value> {
    let mut query = vec![("limit", args.limit.clamp(1, 500).to_string())];
    if let Some(v) = args.source.as_deref().filter(|s| !s.trim().is_empty()) {
        query.push(("source", v.to_owned()));
    }
    if let Some(v) = args.status.as_deref().filter(|s| !s.trim().is_empty()) {
        query.push(("status", v.to_owned()));
    }
    if let Some(v) = args.method.as_deref().filter(|s| !s.trim().is_empty()) {
        query.push(("method", v.to_owned()));
    }
    if let Some(v) = args.error.as_deref().filter(|s| !s.trim().is_empty()) {
        query.push(("error", v.to_owned()));
    }
    if let Some(v) = args.q.as_deref().filter(|s| !s.trim().is_empty()) {
        query.push(("q", v.to_owned()));
    }
    admin.get_json_query("/__admin/logs/recent", &query).await
}

fn print_logs(resp: &Value) {
    let entries = resp["entries"].as_array().map(Vec::as_slice).unwrap_or(&[]);
    let s = TermStyle::for_stdout();
    println!();
    println!(
        "{}",
        s.header(
            "tacive logs",
            &s.dim(&format!("({} entries)", entries.len()))
        )
    );
    println!();
    if entries.is_empty() {
        println!("  {}", s.dim("No matching access logs."));
        println!();
        return;
    }
    for entry in entries {
        let status = entry["status"].as_u64().unwrap_or(0);
        let st_str = format!("{status:<3}");
        let painted_status = if (200..300).contains(&status) {
            s.green(&st_str)
        } else if (400..500).contains(&status) {
            s.yellow(&st_str)
        } else if status >= 500 {
            s.bold_red(&st_str)
        } else {
            s.cyan(&st_str)
        };
        let method = entry["method"].as_str().unwrap_or("-");
        let source_id = entry["sourceId"].as_str().unwrap_or("-");
        let path = entry["path"].as_str().unwrap_or("-");
        let total_ms = entry["totalMs"].as_u64().unwrap_or(0);
        let err_suffix = entry["error"]
            .as_str()
            .filter(|e| !e.is_empty())
            .map(|e| format!("  {}", s.bold_red(e)))
            .unwrap_or_default();
        println!(
            "  {painted_status}  {:<6}  {}  {path}  {}{err_suffix}",
            s.bold(method),
            s.cyan(source_id),
            s.dim(&format!("{total_ms}ms"))
        );
    }
    println!();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tacive_core::{TaciveConfig, build_router};
    use tokio::net::TcpListener;

    async fn spawn_local_gateway() -> String {
        let cfg = TaciveConfig::from_toml_str(
            r#"
listen = "127.0.0.1:0"
admin_token = "test-admin"

[sources.demo]
handler = "http"
origin = "http://127.0.0.1:9"
"#,
        )
        .expect("valid test config");
        let state = cfg.build_state(None, None).await.expect("builds state");
        let app = build_router(Arc::clone(&state));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn status_and_logs_query_local_admin_api() {
        let base_url = spawn_local_gateway().await;
        let admin = AdminClient::from_args(Some(&base_url), Some("test-admin")).unwrap();

        let status = fetch_status(&admin).await.expect("status succeeds");
        assert_eq!(status["health"]["ok"].as_bool(), Some(true));
        assert_eq!(status["totalSources"].as_u64(), Some(1));
        assert_eq!(status["sources"][0]["sourceId"].as_str(), Some("demo"));
        assert!(
            status["sources"][0]["snapshot"]["effectiveLimit"]
                .as_u64()
                .unwrap()
                >= 1
        );
        print_status_report(&status, &base_url);

        let logs = fetch_logs(
            &admin,
            &LogsArgs {
                url: Some(base_url),
                admin_token: Some("test-admin".to_owned()),
                source: Some("demo".to_owned()),
                status: Some("2xx".to_owned()),
                method: None,
                error: None,
                q: None,
                limit: 10,
                json: false,
            },
        )
        .await
        .expect("logs succeeds");
        assert!(logs["entries"].is_array());
        print_logs(&logs);
    }
}
