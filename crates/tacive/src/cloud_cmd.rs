//! `tacive cloud`: operate `tacive-cloud` resources via the Control API (`/api/v1/*`)
//! and run outbound Private Tunnels (`tacive cloud tunnel`).

use anyhow::{Context as _, bail};
use clap::{Args, Subcommand, ValueEnum};
use reqwest::Method;
use serde_json::{Value, json};

use crate::cloud_client::{
    CloudClient, CredentialSource, StoredCloudCredentials, delete_credentials, load_credentials,
    resolve_api_url, save_credentials,
};
use crate::prompt;
use crate::term::TermStyle;
#[cfg(feature = "cloud")]
use crate::tunnel::{TunnelArgs, run_tunnel};

#[derive(Subcommand)]
pub enum CloudCommand {
    /// Authenticate with tacive Cloud using a Control API token and store it locally (0600).
    Login(CloudLoginArgs),
    /// Remove stored tacive Cloud credentials from this machine.
    Logout(CloudLogoutArgs),
    /// Verify the active tacive Cloud credentials and show organization details.
    Status(CloudStatusArgs),
    /// Inspect cloud sources, policies, logs, metrics, and mint scoped access keys.
    Sources {
        #[command(subcommand)]
        action: CloudSourcesCommand,
    },
    /// Inspect, end, or revoke agent sessions in tacive Cloud.
    Sessions {
        #[command(subcommand)]
        action: CloudSessionsCommand,
    },
    /// List, inspect, create, and mint tokens for Private Tunnels.
    Tunnels {
        #[command(subcommand)]
        action: CloudTunnelsCommand,
    },
    /// List shared capacity budgets in tacive Cloud.
    Budgets {
        #[command(subcommand)]
        action: CloudBudgetsCommand,
    },
    /// Run an authenticated raw Control API request (`GET`/`POST`/`PUT`/`PATCH`/`DELETE`).
    Api(CloudApiArgs),
    /// Run a private outbound tunnel connecting your VPC or host to `tacive-cloud`.
    #[cfg(feature = "cloud")]
    Tunnel(TunnelArgs),
    /// Private outbound tunnel (disabled in this build; rebuild with `--features cloud`).
    #[cfg(not(feature = "cloud"))]
    Tunnel,
}

#[derive(Args, Debug, Clone, Default)]
pub struct CloudAuthArgs {
    /// Override the tacive Cloud API base URL (or `TACIVE_API_URL`, default `https://tacive.com`).
    #[arg(long)]
    pub api_url: Option<String>,
    /// Override the Control API bearer token (or `TACIVE_API_TOKEN`).
    #[arg(long)]
    pub token: Option<String>,
}

#[derive(Args, Debug, Clone)]
pub struct CloudLoginArgs {
    /// Override the tacive Cloud API base URL (or `TACIVE_API_URL`, default `https://tacive.com`).
    #[arg(long)]
    pub api_url: Option<String>,
    /// Control API bearer token (or `TACIVE_API_TOKEN`; prompted securely on a TTY if omitted).
    #[arg(long)]
    pub token: Option<String>,
    /// Output JSON instead of human-readable status.
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug, Clone)]
pub struct CloudLogoutArgs {
    /// Output JSON instead of human-readable status.
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug, Clone)]
pub struct CloudStatusArgs {
    #[command(flatten)]
    pub auth: CloudAuthArgs,
    /// Output JSON instead of human-readable status.
    #[arg(long)]
    pub json: bool,
}

#[cfg(feature = "tui")]
impl CloudStatusArgs {
    pub fn default_for_cli() -> Self {
        Self {
            auth: CloudAuthArgs::default(),
            json: false,
        }
    }
}

#[derive(Subcommand, Debug)]
pub enum CloudSourcesCommand {
    /// List sources accessible to the current Control API token.
    List {
        #[command(flatten)]
        auth: CloudAuthArgs,
        #[arg(long)]
        json: bool,
    },
    /// Show details for a single source by slug or ID.
    Show {
        source: String,
        #[command(flatten)]
        auth: CloudAuthArgs,
        #[arg(long)]
        json: bool,
    },
    /// Show the active policy for a source.
    Policy {
        source: String,
        #[command(flatten)]
        auth: CloudAuthArgs,
        #[arg(long)]
        json: bool,
    },
    /// Query recent access logs for a source.
    Logs {
        source: String,
        #[arg(short, long, default_value_t = 50)]
        limit: usize,
        #[arg(long)]
        status: Option<String>,
        #[arg(long)]
        method: Option<String>,
        #[arg(long)]
        error: Option<String>,
        #[arg(short, long)]
        q: Option<String>,
        #[arg(long)]
        cursor: Option<String>,
        #[command(flatten)]
        auth: CloudAuthArgs,
        #[arg(long)]
        json: bool,
    },
    /// Fetch utilization metrics for a source.
    Metrics {
        source: String,
        #[arg(long, default_value = "24h")]
        window: String,
        #[command(flatten)]
        auth: CloudAuthArgs,
        #[arg(long)]
        json: bool,
    },
    /// Mint a short-lived scoped `tc_at_` access key for a source.
    MintKey {
        source: String,
        #[arg(long)]
        label: Option<String>,
        #[arg(long)]
        read_only: bool,
        /// Key lifetime preset (`15m`, `1h`, `6h`, `24h`, `7d`).
        #[arg(long, default_value = "1h")]
        expires: String,
        #[arg(long)]
        purpose: Option<String>,
        #[arg(long)]
        session_id: Option<String>,
        /// Inline shorthand allow rule (repeatable, e.g. `--allow "GET /v1/*"`).
        #[arg(long = "allow")]
        allow: Vec<String>,
        #[command(flatten)]
        auth: CloudAuthArgs,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand, Debug)]
pub enum CloudSessionsCommand {
    /// List recent agent sessions owned by the current token.
    List {
        #[command(flatten)]
        auth: CloudAuthArgs,
        #[arg(long)]
        json: bool,
    },
    /// Show details for a single agent session.
    Show {
        session: String,
        #[command(flatten)]
        auth: CloudAuthArgs,
        #[arg(long)]
        json: bool,
    },
    /// End an open agent session cleanly.
    End {
        session: String,
        #[command(flatten)]
        auth: CloudAuthArgs,
        #[arg(long)]
        json: bool,
    },
    /// Revoke an agent session and all of its active access keys.
    Revoke {
        session: String,
        #[command(flatten)]
        auth: CloudAuthArgs,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand, Debug)]
pub enum CloudTunnelsCommand {
    /// List Private Tunnels in your organization.
    List {
        #[command(flatten)]
        auth: CloudAuthArgs,
        #[arg(long)]
        json: bool,
    },
    /// Show details for a Private Tunnel.
    Show {
        tunnel: String,
        #[command(flatten)]
        auth: CloudAuthArgs,
        #[arg(long)]
        json: bool,
    },
    /// Create a new Private Tunnel and print its initial token once.
    Create {
        name: String,
        #[arg(long)]
        description: Option<String>,
        #[command(flatten)]
        auth: CloudAuthArgs,
        #[arg(long)]
        json: bool,
    },
    /// Mint a new token for an existing Private Tunnel.
    MintToken {
        tunnel: String,
        #[arg(long)]
        name: Option<String>,
        #[command(flatten)]
        auth: CloudAuthArgs,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand, Debug)]
pub enum CloudBudgetsCommand {
    /// List shared capacity budgets in your organization.
    List {
        #[command(flatten)]
        auth: CloudAuthArgs,
        #[arg(long)]
        json: bool,
    },
}

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpMethodArg {
    Get,
    Post,
    Put,
    Patch,
    Delete,
}

impl HttpMethodArg {
    fn to_reqwest(self) -> Method {
        match self {
            Self::Get => Method::GET,
            Self::Post => Method::POST,
            Self::Put => Method::PUT,
            Self::Patch => Method::PATCH,
            Self::Delete => Method::DELETE,
        }
    }
}

#[derive(Args, Debug, Clone)]
pub struct CloudApiArgs {
    /// HTTP method (`GET`, `POST`, `PUT`, `PATCH`, `DELETE`).
    #[arg(value_enum)]
    pub method: HttpMethodArg,
    /// Control API path (e.g. `/sources` or `/api/v1/me`).
    pub path: String,
    /// Optional JSON request body string.
    #[arg(short, long)]
    pub data: Option<String>,
    /// Extra request header in `Name: Value` format (repeatable).
    #[arg(short = 'H', long = "header")]
    pub headers: Vec<String>,
    #[command(flatten)]
    pub auth: CloudAuthArgs,
}

pub async fn run_cloud(action: CloudCommand) -> anyhow::Result<()> {
    match action {
        CloudCommand::Login(args) => run_login(args).await,
        CloudCommand::Logout(args) => run_logout(args),
        CloudCommand::Status(args) => run_status(args).await,
        CloudCommand::Sources { action } => run_sources(action).await,
        CloudCommand::Sessions { action } => run_sessions(action).await,
        CloudCommand::Tunnels { action } => run_tunnels(action).await,
        CloudCommand::Budgets { action } => run_budgets(action).await,
        CloudCommand::Api(args) => run_api(args).await,
        #[cfg(feature = "cloud")]
        CloudCommand::Tunnel(args) => run_tunnel(args).await,
        #[cfg(not(feature = "cloud"))]
        CloudCommand::Tunnel => anyhow::bail!(
            "`tacive cloud tunnel` is not enabled in this build (rebuild with `--features cloud`)"
        ),
    }
}

async fn run_login(args: CloudLoginArgs) -> anyhow::Result<()> {
    let stored = load_credentials()?;
    let api_url = resolve_api_url(args.api_url.as_deref(), stored.as_ref());
    let token = if let Some(tok) = args
        .token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        tok.to_owned()
    } else if let Ok(env_tok) = std::env::var("TACIVE_API_TOKEN")
        && !env_tok.trim().is_empty()
    {
        env_tok.trim().to_owned()
    } else if prompt::is_interactive_tty() {
        prompt::with_prompter(|p| p.secret("tacive Cloud Control API token", None))?
    } else {
        bail!("missing Control API token (pass --token, set TACIVE_API_TOKEN, or run on a TTY)");
    };

    let client = CloudClient::new(api_url.clone(), token.clone())?;
    let me = client.get_json("/me").await?;
    let saved_path = save_credentials(&StoredCloudCredentials { api_url, token })?;

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": true,
                "apiUrl": client.base_url(),
                "credentialsPath": saved_path.display().to_string(),
                "me": me,
            }))?
        );
    } else {
        let s = TermStyle::for_stdout();
        let email = me["user"]["email"].as_str().unwrap_or("unknown");
        let org_name = me["organization"]["name"]
            .as_str()
            .or_else(|| me["team"]["name"].as_str())
            .unwrap_or("unknown");
        let org_slug = me["organization"]["slug"]
            .as_str()
            .or_else(|| me["team"]["slug"].as_str())
            .unwrap_or("");
        let abilities = format_string_array(&me["abilities"]);
        println!();
        println!(
            "{}",
            s.header("tacive cloud login", &s.status_on("authenticated"))
        );
        println!();
        println!("{}", s.kv("API", client.base_url()));
        println!("{}", s.kv("User", email));
        println!("{}", s.kv("Org", &format_org(org_name, org_slug)));
        println!("{}", s.kv("Abilities", &abilities));
        println!(
            "{}",
            s.kv(
                "Stored",
                &format!("{} {}", saved_path.display(), s.dim("(mode 0600)"))
            )
        );
        println!();
    }
    Ok(())
}

fn run_logout(args: CloudLogoutArgs) -> anyhow::Result<()> {
    let removed = delete_credentials()?;
    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({ "removed": removed }))?
        );
    } else {
        let s = TermStyle::for_stdout();
        println!();
        if removed {
            println!("  {} Removed stored tacive Cloud credentials", s.ok());
        } else {
            println!("  {} No stored tacive Cloud credentials found", s.dim("○"));
        }
        println!();
    }
    Ok(())
}

async fn run_status(args: CloudStatusArgs) -> anyhow::Result<()> {
    let (client, source) =
        CloudClient::from_args(args.auth.api_url.as_deref(), args.auth.token.as_deref())?;
    let me = client.get_json("/me").await?;
    print_status(&me, client.base_url(), source, args.json)
}

fn print_status(
    me: &Value,
    api_url: &str,
    source: CredentialSource,
    as_json: bool,
) -> anyhow::Result<()> {
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "apiUrl": api_url,
                "credentialSource": source.as_str(),
                "me": me,
            }))?
        );
        return Ok(());
    }

    let s = TermStyle::for_stdout();
    let email = me["user"]["email"].as_str().unwrap_or("unknown");
    let org_name = me["organization"]["name"]
        .as_str()
        .or_else(|| me["team"]["name"].as_str())
        .unwrap_or("unknown");
    let org_slug = me["organization"]["slug"]
        .as_str()
        .or_else(|| me["team"]["slug"].as_str())
        .unwrap_or("");
    let abilities = format_string_array(&me["abilities"]);
    let scope = format_string_array_or(&me["source_scope"], "all accessible sources");

    println!();
    println!(
        "{}",
        s.header("tacive cloud status", &s.status_on("connected"))
    );
    println!();
    println!("{}", s.kv("API", api_url));
    println!("{}", s.kv("Credential", source.as_str()));
    println!("{}", s.kv("User", email));
    println!("{}", s.kv("Org", &format_org(org_name, org_slug)));
    println!("{}", s.kv("Abilities", &abilities));
    println!("{}", s.kv("Scope", &scope));
    println!();
    Ok(())
}

async fn run_sources(action: CloudSourcesCommand) -> anyhow::Result<()> {
    match action {
        CloudSourcesCommand::List { auth, json } => {
            let (client, _) =
                CloudClient::from_args(auth.api_url.as_deref(), auth.token.as_deref())?;
            let resp = client.get_json("/sources").await?;
            print_sources_list(&resp, json)
        }
        CloudSourcesCommand::Show { source, auth, json } => {
            let (client, _) =
                CloudClient::from_args(auth.api_url.as_deref(), auth.token.as_deref())?;
            let resp = client.get_json(&format!("/sources/{source}")).await?;
            print_json_or_pretty(&resp, json)
        }
        CloudSourcesCommand::Policy { source, auth, json } => {
            let (client, _) =
                CloudClient::from_args(auth.api_url.as_deref(), auth.token.as_deref())?;
            let resp = client
                .get_json(&format!("/sources/{source}/policy"))
                .await?;
            print_json_or_pretty(&resp, json)
        }
        CloudSourcesCommand::Logs {
            source,
            limit,
            status,
            method,
            error,
            q,
            cursor,
            auth,
            json,
        } => {
            let (client, _) =
                CloudClient::from_args(auth.api_url.as_deref(), auth.token.as_deref())?;
            let mut query = vec![("limit", limit.to_string())];
            if let Some(v) = status {
                query.push(("status", v));
            }
            if let Some(v) = method {
                query.push(("method", v));
            }
            if let Some(v) = error {
                query.push(("error", v));
            }
            if let Some(v) = q {
                query.push(("q", v));
            }
            if let Some(v) = cursor {
                query.push(("cursor", v));
            }
            let resp = client
                .get_json_query(&format!("/sources/{source}/logs"), &query)
                .await?;
            print_source_logs(&resp, &source, json)
        }
        CloudSourcesCommand::Metrics {
            source,
            window,
            auth,
            json,
        } => {
            let (client, _) =
                CloudClient::from_args(auth.api_url.as_deref(), auth.token.as_deref())?;
            let resp = client
                .get_json_query(&format!("/sources/{source}/metrics"), &[("window", window)])
                .await?;
            print_json_or_pretty(&resp, json)
        }
        CloudSourcesCommand::MintKey {
            source,
            label,
            read_only,
            expires,
            purpose,
            session_id,
            allow,
            auth,
            json,
        } => {
            let (client, _) =
                CloudClient::from_args(auth.api_url.as_deref(), auth.token.as_deref())?;
            let mut body = serde_json::Map::new();
            body.insert("read_only".to_owned(), Value::Bool(read_only));
            body.insert("expires_preset".to_owned(), Value::String(expires));
            if let Some(v) = label {
                body.insert("label".to_owned(), Value::String(v));
            }
            if let Some(v) = purpose {
                body.insert("purpose".to_owned(), Value::String(v));
            }
            if let Some(v) = session_id {
                body.insert("session_id".to_owned(), Value::String(v));
            }
            if !allow.is_empty() {
                body.insert(
                    "allow".to_owned(),
                    Value::Array(allow.into_iter().map(Value::String).collect()),
                );
            }
            let resp = client
                .post_json(&format!("/sources/{source}/keys"), &Value::Object(body))
                .await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else if let Some(key) = resp["data"]["key"].as_str() {
                println!("{key}");
            } else {
                println!("{}", serde_json::to_string_pretty(&resp)?);
            }
            Ok(())
        }
    }
}

fn print_sources_list(resp: &Value, as_json: bool) -> anyhow::Result<()> {
    if as_json {
        println!("{}", serde_json::to_string_pretty(resp)?);
        return Ok(());
    }
    let items = resp["data"].as_array().map(Vec::as_slice).unwrap_or(&[]);
    let s = TermStyle::for_stdout();
    println!();
    println!(
        "{}",
        s.header(
            "tacive cloud sources",
            &s.dim(&format!("({} total)", items.len()))
        )
    );
    println!();
    if items.is_empty() {
        println!("  {}", s.dim("No sources found."));
        println!();
        return Ok(());
    }
    println!(
        "  {}",
        s.dim(&format!(
            "{:<18} {:<10} {:<12} {:<6} {:<10} {}",
            "SLUG", "HANDLER", "CUSTODY", "CONC", "STATUS", "PROXY HOST"
        ))
    );
    println!("  {}", s.rule(78));
    for item in items {
        let slug = item["slug"].as_str().unwrap_or("-");
        let handler = item["handler"].as_str().unwrap_or("-");
        let custody = item["custody_mode"].as_str().unwrap_or("-");
        let conc = item["max_concurrent"].as_i64().unwrap_or(0);
        let suspended = item["suspended"].as_bool().unwrap_or(false);
        let status = if suspended {
            s.yellow("suspended")
        } else {
            s.green("active")
        };
        let host = item["proxy_host"].as_str().unwrap_or("-");
        println!(
            "  {} {} {:<12} {:<6} {:<10} {}",
            s.bold(&format!("{slug:<18}")),
            s.cyan(&format!("{handler:<10}")),
            custody,
            conc,
            status,
            host
        );
    }
    println!();
    Ok(())
}

fn print_source_logs(resp: &Value, source: &str, as_json: bool) -> anyhow::Result<()> {
    if as_json {
        println!("{}", serde_json::to_string_pretty(resp)?);
        return Ok(());
    }
    let entries = resp["data"].as_array().map(Vec::as_slice).unwrap_or(&[]);
    let s = TermStyle::for_stdout();
    println!();
    println!(
        "{}",
        s.header(
            &format!("tacive cloud sources logs {source}"),
            &s.dim(&format!("({} entries)", entries.len()))
        )
    );
    println!();
    if entries.is_empty() {
        println!("  {}", s.dim("No matching access logs."));
        println!();
        return Ok(());
    }
    for entry in entries {
        let status = entry["status"].as_u64().unwrap_or(0);
        let status_label = format!("{status:<3}");
        let painted_status = if (200..300).contains(&status) {
            s.green(&status_label)
        } else if (400..500).contains(&status) {
            s.yellow(&status_label)
        } else if status >= 500 {
            s.bold_red(&status_label)
        } else {
            s.cyan(&status_label)
        };
        let method = entry["method"].as_str().unwrap_or("-");
        let path = entry["path"].as_str().unwrap_or("-");
        let total_ms = entry["totalMs"]
            .as_u64()
            .or_else(|| entry["total_ms"].as_u64())
            .unwrap_or(0);
        let err_suffix = entry["error"]
            .as_str()
            .filter(|e| !e.is_empty())
            .map(|e| format!("  {}", s.bold_red(e)))
            .unwrap_or_default();
        println!(
            "  {painted_status}  {:<6}  {path}  {}{err_suffix}",
            s.bold(method),
            s.dim(&format!("{total_ms}ms"))
        );
    }
    if let Some(cursor) = resp["meta"]["next_cursor"].as_str() {
        println!();
        println!("  {} Next cursor: {}", s.arrow(), s.dim(cursor));
    }
    println!();
    Ok(())
}

async fn run_sessions(action: CloudSessionsCommand) -> anyhow::Result<()> {
    match action {
        CloudSessionsCommand::List { auth, json } => {
            let (client, _) =
                CloudClient::from_args(auth.api_url.as_deref(), auth.token.as_deref())?;
            let resp = client.get_json("/sessions").await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&resp)?);
                return Ok(());
            }
            let items = resp["data"].as_array().map(Vec::as_slice).unwrap_or(&[]);
            let s = TermStyle::for_stdout();
            println!();
            println!(
                "{}",
                s.header(
                    "tacive cloud sessions",
                    &s.dim(&format!("({} total)", items.len()))
                )
            );
            println!();
            if items.is_empty() {
                println!("  {}", s.dim("No sessions found."));
                println!();
                return Ok(());
            }
            println!(
                "  {}",
                s.dim(&format!(
                    "{:<24} {:<10} {:<18} {}",
                    "SESSION ID", "STATUS", "WORK ID", "PURPOSE"
                ))
            );
            println!("  {}", s.rule(78));
            for item in items {
                let id = item["id"].as_str().unwrap_or("-");
                let status = item["status"].as_str().unwrap_or("-");
                let work_id = item["work_id"].as_str().unwrap_or("-");
                let purpose = item["purpose"].as_str().unwrap_or("-");
                let st_fmt = if status == "open" || status == "active" {
                    s.green(&format!("{status:<10}"))
                } else {
                    s.dim(&format!("{status:<10}"))
                };
                println!(
                    "  {} {st_fmt} {:<18} {purpose}",
                    s.bold(&format!("{id:<24}")),
                    work_id
                );
            }
            println!();
            Ok(())
        }
        CloudSessionsCommand::Show {
            session,
            auth,
            json,
        } => {
            let (client, _) =
                CloudClient::from_args(auth.api_url.as_deref(), auth.token.as_deref())?;
            let resp = client.get_json(&format!("/sessions/{session}")).await?;
            print_json_or_pretty(&resp, json)
        }
        CloudSessionsCommand::End {
            session,
            auth,
            json,
        } => {
            let (client, _) =
                CloudClient::from_args(auth.api_url.as_deref(), auth.token.as_deref())?;
            let resp = client
                .post_json(&format!("/sessions/{session}/end"), &json!({}))
                .await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else {
                let s = TermStyle::for_stdout();
                println!("  {} Ended session {}", s.ok(), s.bold(&session));
            }
            Ok(())
        }
        CloudSessionsCommand::Revoke {
            session,
            auth,
            json,
        } => {
            let (client, _) =
                CloudClient::from_args(auth.api_url.as_deref(), auth.token.as_deref())?;
            let resp = client.delete_json(&format!("/sessions/{session}")).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else {
                let s = TermStyle::for_stdout();
                println!("  {} Revoked session {}", s.ok(), s.bold(&session));
            }
            Ok(())
        }
    }
}

async fn run_tunnels(action: CloudTunnelsCommand) -> anyhow::Result<()> {
    match action {
        CloudTunnelsCommand::List { auth, json } => {
            let (client, _) =
                CloudClient::from_args(auth.api_url.as_deref(), auth.token.as_deref())?;
            let resp = client.get_json("/tunnels").await?;
            print_tunnels_list(&resp, json)
        }
        CloudTunnelsCommand::Show { tunnel, auth, json } => {
            let (client, _) =
                CloudClient::from_args(auth.api_url.as_deref(), auth.token.as_deref())?;
            let resp = client.get_json(&format!("/tunnels/{tunnel}")).await?;
            print_json_or_pretty(&resp, json)
        }
        CloudTunnelsCommand::Create {
            name,
            description,
            auth,
            json,
        } => {
            let (client, _) =
                CloudClient::from_args(auth.api_url.as_deref(), auth.token.as_deref())?;
            let mut body = serde_json::Map::new();
            body.insert("name".to_owned(), Value::String(name));
            if let Some(desc) = description {
                body.insert("description".to_owned(), Value::String(desc));
            }
            let resp = client.post_json("/tunnels", &Value::Object(body)).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else {
                let s = TermStyle::for_stdout();
                let slug = resp["data"]["slug"].as_str().unwrap_or("-");
                let raw_tok = resp["token"]["plain_text_token"].as_str().unwrap_or("");
                println!();
                println!("  {} Created Private Tunnel {}", s.ok(), s.bold(slug));
                if !raw_tok.is_empty() {
                    println!();
                    println!("{}", s.kv("Token", &s.cyan(raw_tok)));
                    println!("  {}", s.dim("Copy this token now — it is shown once."));
                }
                println!();
            }
            Ok(())
        }
        CloudTunnelsCommand::MintToken {
            tunnel,
            name,
            auth,
            json,
        } => {
            let (client, _) =
                CloudClient::from_args(auth.api_url.as_deref(), auth.token.as_deref())?;
            let mut body = serde_json::Map::new();
            if let Some(label) = name {
                body.insert("name".to_owned(), Value::String(label));
            }
            let resp = client
                .post_json(&format!("/tunnels/{tunnel}/tokens"), &Value::Object(body))
                .await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else if let Some(tok) = resp["data"]["plain_text_token"].as_str() {
                println!("{tok}");
            } else {
                println!("{}", serde_json::to_string_pretty(&resp)?);
            }
            Ok(())
        }
    }
}

fn print_tunnels_list(resp: &Value, as_json: bool) -> anyhow::Result<()> {
    if as_json {
        println!("{}", serde_json::to_string_pretty(resp)?);
        return Ok(());
    }
    let items = resp["data"].as_array().map(Vec::as_slice).unwrap_or(&[]);
    let s = TermStyle::for_stdout();
    println!();
    println!(
        "{}",
        s.header(
            "tacive cloud tunnels",
            &s.dim(&format!("({} total)", items.len()))
        )
    );
    println!();
    if items.is_empty() {
        println!("  {}", s.dim("No Private Tunnels found."));
        println!();
        return Ok(());
    }
    println!(
        "  {}",
        s.dim(&format!(
            "{:<22} {:<10} {:<12} {}",
            "SLUG", "REPLICAS", "STATUS", "NAME"
        ))
    );
    println!("  {}", s.rule(72));
    for item in items {
        let slug = item["slug"].as_str().unwrap_or("-");
        let name = item["name"].as_str().unwrap_or("-");
        let replicas = item["connected_replicas"].as_u64().unwrap_or(0);
        let revoked = item["revoked_at"].is_string();
        let status = if revoked {
            s.bold_red("revoked")
        } else if replicas > 0 {
            s.green("connected")
        } else {
            s.dim("offline")
        };
        println!(
            "  {} {:<10} {:<12} {name}",
            s.bold(&format!("{slug:<22}")),
            replicas,
            status
        );
    }
    println!();
    Ok(())
}

async fn run_budgets(action: CloudBudgetsCommand) -> anyhow::Result<()> {
    match action {
        CloudBudgetsCommand::List { auth, json } => {
            let (client, _) =
                CloudClient::from_args(auth.api_url.as_deref(), auth.token.as_deref())?;
            let resp = client.get_json("/budgets").await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&resp)?);
                return Ok(());
            }
            let items = resp["data"].as_array().map(Vec::as_slice).unwrap_or(&[]);
            let s = TermStyle::for_stdout();
            println!();
            println!(
                "{}",
                s.header(
                    "tacive cloud budgets",
                    &s.dim(&format!("({} total)", items.len()))
                )
            );
            println!();
            if items.is_empty() {
                println!("  {}", s.dim("No capacity budgets found."));
                println!();
                return Ok(());
            }
            println!(
                "  {}",
                s.dim(&format!(
                    "{:<22} {:<8} {:<8} {:<8} {}",
                    "SLUG", "MODE", "MAX", "SOURCES", "NAME"
                ))
            );
            println!("  {}", s.rule(72));
            for item in items {
                let slug = item["slug"].as_str().unwrap_or("-");
                let mode = item["mode"].as_str().unwrap_or("-");
                let max = item["max_concurrent"].as_i64().unwrap_or(0);
                let count = item["members"].as_array().map_or(0, Vec::len);
                let name = item["name"].as_str().unwrap_or("-");
                println!(
                    "  {} {:<8} {:<8} {:<8} {name}",
                    s.bold(&format!("{slug:<22}")),
                    mode,
                    max,
                    count
                );
            }
            println!();
            Ok(())
        }
    }
}

async fn run_api(args: CloudApiArgs) -> anyhow::Result<()> {
    let (client, _) =
        CloudClient::from_args(args.auth.api_url.as_deref(), args.auth.token.as_deref())?;
    let body = match args.data.as_deref() {
        Some(raw) => Some(
            serde_json::from_str::<Value>(raw)
                .with_context(|| "parsing `--data` argument as JSON")?,
        ),
        None => None,
    };
    let headers = parse_headers(&args.headers)?;
    let (status, text) = client
        .request_raw(
            args.method.to_reqwest(),
            &args.path,
            body.as_ref(),
            &headers,
        )
        .await?;

    if !text.trim().is_empty() {
        if let Ok(val) = serde_json::from_str::<Value>(&text) {
            println!("{}", serde_json::to_string_pretty(&val)?);
        } else {
            println!("{text}");
        }
    }

    if !status.is_success() {
        bail!("HTTP {status} from {}", args.path);
    }
    Ok(())
}

fn parse_headers(raw_headers: &[String]) -> anyhow::Result<Vec<(String, String)>> {
    let mut out = Vec::with_capacity(raw_headers.len());
    for raw in raw_headers {
        let Some((name, val)) = raw.split_once(':') else {
            bail!("invalid `--header` `{raw}`: expected `Name: Value`");
        };
        let n = name.trim();
        if n.is_empty() {
            bail!("invalid `--header` `{raw}`: header name cannot be empty");
        }
        out.push((n.to_owned(), val.trim().to_owned()));
    }
    Ok(out)
}

fn print_json_or_pretty(val: &Value, _as_json: bool) -> anyhow::Result<()> {
    println!("{}", serde_json::to_string_pretty(val)?);
    Ok(())
}

fn format_org(name: &str, slug: &str) -> String {
    if slug.is_empty() {
        name.to_owned()
    } else {
        format!("{name} ({slug})")
    }
}

fn format_string_array(val: &Value) -> String {
    format_string_array_or(val, "none")
}

fn format_string_array_or(val: &Value, fallback: &str) -> String {
    let Some(arr) = val.as_array() else {
        return fallback.to_owned();
    };
    let items: Vec<&str> = arr.iter().filter_map(Value::as_str).collect();
    if items.is_empty() {
        fallback.to_owned()
    } else {
        items.join(", ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::routing::get;
    use tokio::net::TcpListener;

    async fn spawn_mock_cloud() -> String {
        let app = Router::new()
            .route(
                "/api/v1/me",
                get(|| async {
                    axum::Json(json!({
                        "user": { "id": 1, "name": "Ada", "email": "ada@example.com" },
                        "organization": { "id": 9, "name": "Acme", "slug": "acme" },
                        "abilities": ["sources:read", "sessions:read"],
                        "source_scope": []
                    }))
                }),
            )
            .route(
                "/api/v1/sources",
                get(|| async {
                    axum::Json(json!({
                        "data": [
                            {
                                "id": 1,
                                "slug": "stripe",
                                "handler": "http",
                                "custody_mode": "managed",
                                "max_concurrent": 10,
                                "suspended": false,
                                "proxy_host": "stripe.tacive.cloud"
                            }
                        ]
                    }))
                }),
            )
            .route(
                "/api/v1/sources/stripe/logs",
                get(|| async {
                    axum::Json(json!({
                        "data": [
                            { "status": 200, "method": "GET", "path": "/v1/charges", "totalMs": 42 }
                        ],
                        "meta": { "next_cursor": null, "limit": 50 }
                    }))
                }),
            )
            .route(
                "/api/v1/tunnels",
                get(|| async {
                    axum::Json(json!({
                        "data": [
                            {
                                "id": 2,
                                "slug": "prod-vpc",
                                "name": "Production VPC",
                                "connected_replicas": 2,
                                "revoked_at": null
                            }
                        ]
                    }))
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn cloud_client_queries_mock_control_api_endpoints() {
        let base_url = spawn_mock_cloud().await;
        let client = CloudClient::new(base_url.clone(), "tca_test".to_owned()).unwrap();

        let me = client.get_json("/me").await.unwrap();
        assert_eq!(me["user"]["email"].as_str(), Some("ada@example.com"));
        print_status(&me, &base_url, CredentialSource::Flag, false).unwrap();

        let sources = client.get_json("/sources").await.unwrap();
        assert_eq!(sources["data"][0]["slug"].as_str(), Some("stripe"));
        print_sources_list(&sources, false).unwrap();

        let logs = client
            .get_json_query(
                "/sources/stripe/logs",
                &[("limit", "10".to_owned()), ("status", "2xx".to_owned())],
            )
            .await
            .unwrap();
        assert_eq!(logs["data"][0]["status"].as_u64(), Some(200));
        print_source_logs(&logs, "stripe", false).unwrap();

        let tunnels = client.get_json("/tunnels").await.unwrap();
        assert_eq!(tunnels["data"][0]["slug"].as_str(), Some("prod-vpc"));
        print_tunnels_list(&tunnels, false).unwrap();

        let (status, text) = client
            .request_raw(Method::GET, "/api/v1/me", None, &[])
            .await
            .unwrap();
        assert!(status.is_success());
        assert!(text.contains("acme"));
    }

    #[test]
    fn parses_header_pairs_and_rejects_invalid_entries() {
        let parsed = parse_headers(&["X-Custom: abc:123".to_owned()]).unwrap();
        assert_eq!(parsed, vec![("X-Custom".to_owned(), "abc:123".to_owned())]);
        assert!(parse_headers(&["MissingColon".to_owned()]).is_err());
        assert!(parse_headers(&[": empty".to_owned()]).is_err());
    }
}
