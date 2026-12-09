//! `tacive mcp`:
//! - `tacive mcp serve`: local stdio JSON-RPC 2.0 MCP server. By default,
//!   auto-attaches to a running `tacive serve` daemon (`POST /mcp`) when healthy,
//!   or runs in-process from `tacive.toml` if no daemon is running.
//! - `tacive mcp pin`: probe a live MCP source via `/actions/preflight` and print
//!   a ready-to-paste `strict` schema pinning TOML configuration.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, bail};
use clap::{Args, Subcommand};
use serde_json::{Value, json};
use tacive_core::{McpCaller, StderrAccessLogSink, TaciveConfig, handle_jsonrpc_value};
use tacive_sdk::CallerIdentity;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};

use crate::admin_client::AdminClient;
use crate::term::TermStyle;

#[derive(Subcommand, Debug)]
pub enum McpCommand {
    /// Start an MCP stdio server (auto-attaches to `POST /mcp`, or runs in-process from `--config`).
    Serve(McpServeArgs),
    /// Inspect discovered MCP tools and generate SHA-256 `pinned_tools` TOML config.
    Pin(McpPinArgs),
}

const MCP_SERVE_AFTER_LONG_HELP: &str = "\
Agent harness `mcp.json`:
  {
    \"mcpServers\": {
      \"tacive\": { \"command\": \"tacive\", \"args\": [\"mcp\", \"serve\"] }
    }
  }

Behavior:
  Probes `TACIVE_URL/healthz` (default http://127.0.0.1:8080) and bridges over
  `POST /mcp` when `tacive serve` is running, or runs in-process from `--config`
  with access logs sent to stderr (pass `--standalone` to skip probing).";

#[derive(Args, Debug, Clone)]
#[command(after_long_help = MCP_SERVE_AFTER_LONG_HELP)]
pub struct McpServeArgs {
    /// Explicit tacive gateway URL to bridge over HTTP (`POST <url>/mcp`). Omit to auto-detect `TACIVE_URL` / `http://127.0.0.1:8080` and fall back to `--config`.
    #[arg(long)]
    pub url: Option<String>,
    /// Bearer token for `POST /mcp` (defaults to `TACIVE_MCP_TOKEN`, then `TACIVE_ADMIN_TOKEN`).
    #[arg(long)]
    pub token: Option<String>,
    /// Force running in-process directly from `--config` even if a local daemon is running.
    #[arg(long)]
    pub standalone: bool,
    /// Config TOML path used when running in-process (standalone or no running daemon).
    #[arg(short, long, default_value = "tacive.toml")]
    pub config: PathBuf,
    /// Disable admin tools (`get_source_usage`, `search_source_logs`, `explain_source_policy`, `preflight_source`, `connect_source`) in in-process mode.
    #[arg(long)]
    pub no_admin: bool,
    /// Enforce read-only HTTP methods (`GET`/`HEAD`/`OPTIONS`) in in-process mode.
    #[arg(long)]
    pub read_only: bool,
}

#[derive(Args, Debug)]
pub struct McpPinArgs {
    /// MCP source ID on the running tacive instance (prompted interactively on a TTY if omitted).
    pub source: Option<String>,
    /// Local config file used as fallback source list when picking interactively.
    #[arg(short, long, default_value = "tacive.toml")]
    pub config: PathBuf,
    /// Running tacive gateway URL (defaults to `TACIVE_URL` or `http://127.0.0.1:8080`).
    #[arg(long)]
    pub url: Option<String>,
    /// Admin bearer token (defaults to `TACIVE_ADMIN_TOKEN`).
    #[arg(long)]
    pub admin_token: Option<String>,
    /// Include only tools annotated with `readOnlyHint: true`.
    #[arg(long)]
    pub read_only_only: bool,
    /// Output raw preflight JSON instead of TOML snippet.
    #[arg(long)]
    pub json: bool,
}

#[cfg(feature = "tui")]
impl McpPinArgs {
    pub fn default_for_cli() -> Self {
        Self {
            source: None,
            config: PathBuf::from("tacive.toml"),
            url: None,
            admin_token: None,
            read_only_only: false,
            json: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct DiscoveredTool {
    pub name: String,
    pub fingerprint: String,
    pub read_only_hint: bool,
    pub pin_status: String,
}

pub fn format_pinned_tools_toml(
    source_id: &str,
    tools: &[DiscoveredTool],
    read_only_only: bool,
) -> String {
    let mut lines = Vec::new();
    lines.push(format!("[sources.{source_id}.settings]"));
    lines.push("pin_mode = \"strict\"".to_owned());
    lines.push(String::new());
    lines.push(format!("[sources.{source_id}.settings.pinned_tools]"));

    for tool in tools {
        if read_only_only && !tool.read_only_hint {
            continue;
        }
        let escaped_name =
            serde_json::to_string(&tool.name).unwrap_or_else(|_| format!("\"{}\"", tool.name));
        let ro_note = if tool.read_only_hint {
            " # readOnly"
        } else {
            ""
        };
        lines.push(format!(
            "{escaped_name} = \"{}\"{ro_note}",
            tool.fingerprint
        ));
    }

    lines.join("\n")
}

pub async fn run_mcp(cmd: McpCommand) -> anyhow::Result<()> {
    match cmd {
        McpCommand::Serve(args) => run_mcp_serve(args).await,
        McpCommand::Pin(args) => run_mcp_pin(args).await,
    }
}

async fn run_mcp_serve(args: McpServeArgs) -> anyhow::Result<()> {
    if args.standalone {
        return run_mcp_serve_standalone(&args).await;
    }

    if let Some(explicit_url) = args.url.as_deref() {
        let base_url = resolve_mcp_url(Some(explicit_url));
        let token = resolve_mcp_token(args.token.as_deref())?;
        return run_mcp_serve_bridge(&base_url, &token).await;
    }

    let s = TermStyle::for_stderr();
    let candidate_url = resolve_mcp_url(None);
    if probe_healthz(&candidate_url).await
        && let Ok(token) = resolve_mcp_token(args.token.as_deref())
    {
        eprintln!(
            "  {} {}  connected to {}",
            s.arrow(),
            s.bold("tacive mcp"),
            s.cyan(&candidate_url)
        );
        return run_mcp_serve_bridge(&candidate_url, &token).await;
    }

    if args.config.is_file() {
        eprintln!(
            "  {} {}  running in-process from {}",
            s.arrow(),
            s.bold("tacive mcp"),
            s.cyan(&args.config.display().to_string())
        );
        return run_mcp_serve_standalone(&args).await;
    }

    bail!(
        "no running tacive daemon at {candidate_url} and {} not found — run `tacive init` first or pass --url / --config",
        args.config.display()
    );
}

async fn probe_healthz(base_url: &str) -> bool {
    let Ok(client) = reqwest::Client::builder()
        .timeout(Duration::from_millis(250))
        .build()
    else {
        return false;
    };
    let health_url = format!("{}/healthz", base_url.trim_end_matches('/'));
    client
        .get(health_url)
        .send()
        .await
        .is_ok_and(|resp| resp.status().is_success())
}

async fn run_mcp_serve_standalone(args: &McpServeArgs) -> anyhow::Result<()> {
    let stdin = BufReader::new(tokio::io::stdin());
    let stdout = tokio::io::stdout();
    let cfg = TaciveConfig::from_file(&args.config)?;
    if !cfg.mcp.enabled {
        bail!(
            "MCP server is disabled (`[mcp] enabled = false`) in {}",
            args.config.display()
        );
    }
    let base_dir = args.config.parent();
    let state = cfg
        .build_state(base_dir, Some(Arc::new(StderrAccessLogSink)))
        .await?;
    let allowed_sources = if cfg.mcp.allowed_sources.is_empty() {
        None
    } else {
        Some(cfg.mcp.allowed_sources.clone())
    };
    let read_only = args.read_only || cfg.mcp.read_only;
    let is_admin = !args.no_admin && !read_only && allowed_sources.is_none();
    let caller = standalone_caller_with_sources(is_admin, read_only, allowed_sources);
    serve_stdio_loop(stdin, stdout, |payload| {
        let state = Arc::clone(&state);
        let caller = caller.clone();
        async move { handle_jsonrpc_value(&state, &caller, None, payload).await }
    })
    .await
}

async fn run_mcp_serve_bridge(base_url: &str, token: &str) -> anyhow::Result<()> {
    let stdin = BufReader::new(tokio::io::stdin());
    let stdout = tokio::io::stdout();
    let endpoint = format!("{}/mcp", base_url.trim_end_matches('/'));
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(60))
        .build()
        .context("failed building HTTP client for MCP bridge")?;

    serve_stdio_loop(stdin, stdout, |payload| {
        let client = client.clone();
        let endpoint = endpoint.clone();
        let token = token.to_owned();
        async move { forward_jsonrpc_http(&client, &endpoint, &token, payload).await }
    })
    .await
}

#[cfg(test)]
fn standalone_caller(is_admin: bool, read_only: bool) -> McpCaller {
    standalone_caller_with_sources(is_admin, read_only, None)
}

fn standalone_caller_with_sources(
    is_admin: bool,
    read_only: bool,
    allowed_sources: Option<Vec<String>>,
) -> McpCaller {
    McpCaller {
        subject: "local-stdio".to_owned(),
        is_admin,
        allowed_sources,
        identity: CallerIdentity {
            subject: Some("local-stdio".to_owned()),
            read_only,
            ..Default::default()
        },
    }
}

fn resolve_mcp_url(explicit: Option<&str>) -> String {
    if let Some(u) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        return u.trim_end_matches('/').to_owned();
    }
    if let Ok(u) = std::env::var("TACIVE_URL")
        && !u.trim().is_empty()
    {
        return u.trim().trim_end_matches('/').to_owned();
    }
    "http://127.0.0.1:8080".to_owned()
}

fn resolve_mcp_token(explicit: Option<&str>) -> anyhow::Result<String> {
    if let Some(t) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(t.to_owned());
    }
    for var in ["TACIVE_MCP_TOKEN", "TACIVE_ADMIN_TOKEN"] {
        if let Ok(val) = std::env::var(var)
            && !val.trim().is_empty()
        {
            return Ok(val.trim().to_owned());
        }
    }
    bail!(
        "missing bearer token: pass --token or set TACIVE_MCP_TOKEN / TACIVE_ADMIN_TOKEN (or pass --standalone)"
    );
}

async fn forward_jsonrpc_http(
    client: &reqwest::Client,
    endpoint: &str,
    token: &str,
    payload: Value,
) -> Option<Value> {
    let id = payload.get("id").cloned();
    let is_notification = id.is_none()
        || payload
            .get("method")
            .and_then(Value::as_str)
            .is_some_and(|m| m.starts_with("notifications/"));

    let resp = match client
        .post(endpoint)
        .bearer_auth(token)
        .json(&payload)
        .send()
        .await
    {
        Ok(r) => r,
        Err(err) => {
            if is_notification {
                return None;
            }
            let sanitized = err.without_url();
            return Some(json!({
                "jsonrpc": "2.0",
                "id": id.unwrap_or(Value::Null),
                "error": {
                    "code": -32000,
                    "message": format!("failed reaching {endpoint}: {sanitized}"),
                }
            }));
        }
    };

    const MAX_MCP_BRIDGE_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
    let status = resp.status();
    if status == reqwest::StatusCode::ACCEPTED {
        return None;
    }
    if resp
        .content_length()
        .is_some_and(|len| len as usize > MAX_MCP_BRIDGE_RESPONSE_BYTES)
    {
        if is_notification {
            return None;
        }
        return Some(json!({
            "jsonrpc": "2.0",
            "id": id.unwrap_or(Value::Null),
            "error": {
                "code": -32000,
                "message": "MCP server response exceeded 16 MiB bridge limit",
            }
        }));
    }

    let mut resp = resp;
    let mut body_bytes = Vec::new();
    while let Some(chunk) = match resp.chunk().await {
        Ok(c) => c,
        Err(err) => {
            if is_notification {
                return None;
            }
            let sanitized = err.without_url();
            return Some(json!({
                "jsonrpc": "2.0",
                "id": id.unwrap_or(Value::Null),
                "error": {
                    "code": -32000,
                    "message": format!("failed reading HTTP {status} response from {endpoint}: {sanitized}"),
                }
            }));
        }
    } {
        if body_bytes.len().saturating_add(chunk.len()) > MAX_MCP_BRIDGE_RESPONSE_BYTES {
            if is_notification {
                return None;
            }
            return Some(json!({
                "jsonrpc": "2.0",
                "id": id.unwrap_or(Value::Null),
                "error": {
                    "code": -32000,
                    "message": "MCP server response exceeded 16 MiB bridge limit",
                }
            }));
        }
        body_bytes.extend_from_slice(&chunk);
    }
    let body_text = String::from_utf8_lossy(&body_bytes).into_owned();

    if status.is_success() {
        if body_text.trim().is_empty() {
            return None;
        }
        return match serde_json::from_str::<Value>(&body_text) {
            Ok(v) => Some(v),
            Err(err) => {
                if is_notification {
                    None
                } else {
                    Some(json!({
                        "jsonrpc": "2.0",
                        "id": id.unwrap_or(Value::Null),
                        "error": {
                            "code": -32000,
                            "message": format!("invalid JSON from {endpoint}: {err}"),
                        }
                    }))
                }
            }
        };
    }

    if is_notification {
        return None;
    }
    if let Ok(v) = serde_json::from_str::<Value>(&body_text)
        && v.get("jsonrpc").is_some()
        && v.get("error").is_some()
    {
        return Some(v);
    }
    Some(json!({
        "jsonrpc": "2.0",
        "id": id.unwrap_or(Value::Null),
        "error": {
            "code": -32000,
            "message": format!("HTTP {status} from {endpoint}: {body_text}"),
        }
    }))
}

async fn read_line_bounded<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_bytes: usize,
) -> anyhow::Result<Option<String>> {
    buf.clear();
    let mut oversized = false;
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if buf.is_empty() && !oversized {
                return Ok(None);
            }
            break;
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            if !oversized {
                let take = &available[..pos];
                if buf.len().saturating_add(take.len()) > max_bytes {
                    oversized = true;
                } else {
                    buf.extend_from_slice(take);
                }
            }
            reader.consume(pos + 1);
            break;
        }
        let len = available.len();
        if !oversized {
            if buf.len().saturating_add(len) > max_bytes {
                oversized = true;
            } else {
                buf.extend_from_slice(available);
            }
        }
        reader.consume(len);
    }
    if oversized {
        bail!("MCP stdio JSON-RPC line exceeded {max_bytes} byte limit");
    }
    Ok(Some(String::from_utf8_lossy(buf).into_owned()))
}

async fn serve_stdio_loop<R, W, F, Fut>(
    mut reader: R,
    mut writer: W,
    mut handler: F,
) -> anyhow::Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
    F: FnMut(Value) -> Fut,
    Fut: std::future::Future<Output = Option<Value>>,
{
    const MAX_STDIO_LINE_BYTES: usize = 4 * 1024 * 1024;
    let mut buf = Vec::new();
    loop {
        let line = match read_line_bounded(&mut reader, &mut buf, MAX_STDIO_LINE_BYTES).await {
            Ok(Some(l)) => l,
            Ok(None) => break,
            Err(err) => {
                let err_resp = serde_json::to_string(&json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": {
                        "code": -32600,
                        "message": err.to_string(),
                    }
                }))?;
                writer.write_all(err_resp.as_bytes()).await?;
                writer.write_all(b"\n").await?;
                writer.flush().await?;
                continue;
            }
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let response = match serde_json::from_str::<Value>(trimmed) {
            Ok(payload) => handler(payload).await,
            Err(err) => Some(json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": {
                    "code": -32700,
                    "message": format!("Parse error: {err}"),
                }
            })),
        };
        if let Some(resp_val) = response {
            let encoded = serde_json::to_string(&resp_val)?;
            writer.write_all(encoded.as_bytes()).await?;
            writer.write_all(b"\n").await?;
            writer.flush().await?;
        }
    }
    Ok(())
}

async fn run_mcp_pin(args: McpPinArgs) -> anyhow::Result<()> {
    let admin = AdminClient::from_args(args.url.as_deref(), args.admin_token.as_deref())?;
    let source = match args.source {
        Some(s) => s,
        None if crate::prompt::is_interactive_tty() => {
            crate::prompt::pick_source_from_admin(&admin, Some(&args.config)).await?
        }
        None => bail!("missing required `<source>` argument"),
    };
    let resp = admin
        .post_json(
            &format!("/__admin/sources/{source}/actions/preflight"),
            &serde_json::json!({}),
        )
        .await?;

    if args.json {
        println!("{}", serde_json::to_string_pretty(&resp)?);
        return Ok(());
    }

    let Some(arr) = resp.get("tools").and_then(|v| v.as_array()) else {
        bail!("source `{source}` preflight response did not return an MCP `tools` array");
    };

    let mut tools = Vec::with_capacity(arr.len());
    for item in arr {
        let name = item["name"].as_str().unwrap_or("").trim().to_owned();
        let fingerprint = item["fingerprint"].as_str().unwrap_or("").trim().to_owned();
        if name.is_empty() || fingerprint.len() != 64 {
            continue;
        }
        let read_only_hint = item["readOnlyHint"].as_bool().unwrap_or(false);
        let pin_status = item["pinStatus"].as_str().unwrap_or("unpinned").to_owned();
        tools.push(DiscoveredTool {
            name,
            fingerprint,
            read_only_hint,
            pin_status,
        });
    }

    if !args.read_only_only && !tools.is_empty() && crate::prompt::is_interactive_tty() {
        let tool_opts: Vec<crate::prompt::SelectOption> = tools
            .iter()
            .map(|t| crate::prompt::SelectOption {
                value: t.name.clone(),
                label: t.name.clone(),
                badge: Some(if t.read_only_hint {
                    "read-only".to_owned()
                } else {
                    "write".to_owned()
                }),
                detail: Some(format!(
                    "status: {} · sha256: {}...",
                    t.pin_status,
                    &t.fingerprint[..12]
                )),
            })
            .collect();
        let initial_checked = vec![true; tool_opts.len()];
        let picked = crate::prompt::with_prompter(|p| {
            p.multi_select("Select tools to pin", &tool_opts, true, &initial_checked)
        })?;
        tools = picked.into_iter().map(|i| tools[i].clone()).collect();
    }

    let s = TermStyle::for_stderr();
    eprintln!();
    eprintln!(
        "{}",
        s.header(
            &format!("tacive mcp pin ({source})"),
            &s.dim(&format!("({} tools)", tools.len()))
        )
    );
    eprintln!();
    eprintln!(
        "  {}",
        s.dim(&format!(
            "{:<22} {:<10} {:<10} {}",
            "TOOL", "ACCESS", "STATUS", "SHA-256"
        ))
    );
    eprintln!("  {}", s.rule(60));
    for t in &tools {
        let mode = if t.read_only_hint {
            s.green(&format!("{:<10}", "read-only"))
        } else {
            s.yellow(&format!("{:<10}", "write"))
        };
        eprintln!(
            "  {} {} {:<10} {}...",
            s.bold(&format!("{:<22}", t.name)),
            mode,
            t.pin_status,
            s.dim(&t.fingerprint[..12])
        );
    }
    eprintln!();

    let toml_out = format_pinned_tools_toml(&source, &tools, args.read_only_only);
    println!("{toml_out}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_valid_strict_pinned_tools_toml_and_filters_read_only() {
        let tools = vec![
            DiscoveredTool {
                name: "list_repos".to_owned(),
                fingerprint: "a".repeat(64),
                read_only_hint: true,
                pin_status: "unpinned".to_owned(),
            },
            DiscoveredTool {
                name: "delete_repo".to_owned(),
                fingerprint: "b".repeat(64),
                read_only_hint: false,
                pin_status: "unpinned".to_owned(),
            },
        ];

        let snippet = format_pinned_tools_toml("gh-mcp", &tools, true);
        let parsed: toml::Value = toml::from_str(&snippet).expect("valid TOML");
        let pinned = parsed["sources"]["gh-mcp"]["settings"]["pinned_tools"]
            .as_table()
            .unwrap();
        assert_eq!(pinned.len(), 1);
        assert_eq!(pinned["list_repos"].as_str(), Some("a".repeat(64).as_str()));
        assert!(!pinned.contains_key("delete_repo"));
    }

    #[tokio::test]
    async fn serve_stdio_standalone_with_io_handles_mcp_lifecycle() {
        let cfg = TaciveConfig::from_toml_str(
            r#"
            listen = "127.0.0.1:8080"

            [sources.demo]
            handler = "http"
            origin = "https://httpbin.org"
            allow_anonymous = true
            "#,
        )
        .expect("parse starter config");
        let state = cfg
            .build_state(None, Some(Arc::new(StderrAccessLogSink)))
            .await
            .expect("build standalone state");
        let caller = standalone_caller(true, false);

        let input = concat!(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"0.1"}}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_sources","arguments":{}}}"#,
            "\n",
        );

        let reader = BufReader::new(std::io::Cursor::new(input.as_bytes()));
        let mut out_buf: Vec<u8> = Vec::new();
        serve_stdio_loop(reader, &mut out_buf, |payload| {
            let state = Arc::clone(&state);
            let caller = caller.clone();
            async move { handle_jsonrpc_value(&state, &caller, None, payload).await }
        })
        .await
        .expect("stdio loop succeeds");

        let out_str = String::from_utf8(out_buf).expect("valid utf8 output");
        let lines: Vec<Value> = out_str
            .lines()
            .map(|l| serde_json::from_str(l).expect("valid single-line JSON-RPC"))
            .collect();
        // Notification produces no output -> 3 response lines for ids 1, 2, 3.
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[0]["id"], 1);
        assert_eq!(lines[0]["result"]["serverInfo"]["name"], "tacive");
        assert!(
            lines[0]["result"]["instructions"]
                .as_str()
                .is_some_and(|s| s.contains("list_sources"))
        );
        assert_eq!(lines[1]["id"], 2);
        let tools = lines[1]["result"]["tools"].as_array().unwrap();
        assert!(tools.iter().any(|t| t["name"] == "list_sources"));
        assert!(tools.iter().any(|t| t["name"] == "get_source_policy"));
        assert!(tools.iter().any(|t| t["name"] == "source_read_request"));
        assert!(tools.iter().any(|t| t["name"] == "source_request"));
        assert!(tools.iter().any(|t| t["name"] == "get_source_usage"));
        assert!(tools.iter().any(|t| t["name"] == "search_source_logs"));
        assert!(tools.iter().any(|t| t["name"] == "explain_source_policy"));
        assert!(tools.iter().any(|t| t["name"] == "preflight_source"));
        // Dynamic capability gating: no DB or MCP source is configured, so those tools are omitted.
        assert!(!tools.iter().any(|t| t["name"] == "source_query"));
        assert!(!tools.iter().any(|t| t["name"] == "source_list_tools"));
        assert_eq!(lines[2]["id"], 3);
        let text = lines[2]["result"]["content"][0]["text"]
            .as_str()
            .expect("text content");
        let parsed: Value = serde_json::from_str(text).expect("tool JSON output");
        assert_eq!(parsed["sources"][0]["id"], "demo");
    }
}
