//! `tacive connect <source>`: launch OAuth 2.0 Connect PKCE authorization cleanly from the CLI.

use std::path::PathBuf;

use anyhow::Context as _;
use clap::Args;

use crate::admin_client::AdminClient;
use crate::term::TermStyle;

#[derive(Args, Debug)]
pub struct ConnectArgs {
    /// Target source ID configured in the running tacive server (prompted interactively on a TTY if omitted).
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
    /// Optional per-user subject (`sub`) for user-scoped OAuth2 grants.
    #[arg(long)]
    pub subject: Option<String>,
    /// Override redirect callback URL.
    #[arg(long)]
    pub redirect_uri: Option<String>,
    /// Override OAuth client_id.
    #[arg(long)]
    pub client_id: Option<String>,
    /// Override OAuth client_secret.
    #[arg(long)]
    pub client_secret: Option<String>,
    /// Override requested OAuth scopes string.
    #[arg(long)]
    pub scopes: Option<String>,
    /// Do not attempt to open the authorization URL in the system browser.
    #[arg(long)]
    pub no_open: bool,
    /// Output raw JSON response from `/connect/start`.
    #[arg(long)]
    pub json: bool,
}

#[cfg(feature = "tui")]
impl ConnectArgs {
    pub fn default_for_cli() -> Self {
        Self {
            source: None,
            config: PathBuf::from("tacive.toml"),
            url: None,
            admin_token: None,
            subject: None,
            redirect_uri: None,
            client_id: None,
            client_secret: None,
            scopes: None,
            no_open: false,
            json: false,
        }
    }
}

pub async fn run_connect(args: ConnectArgs) -> anyhow::Result<()> {
    let admin = AdminClient::from_args(args.url.as_deref(), args.admin_token.as_deref())?;
    let source = match args.source {
        Some(s) => s,
        None if crate::prompt::is_interactive_tty() => {
            crate::prompt::pick_source_from_admin(&admin, Some(&args.config)).await?
        }
        None => anyhow::bail!("missing required `<source>` argument"),
    };

    let mut body = serde_json::Map::new();
    if let Some(sub) = args.subject {
        body.insert("subject".to_owned(), serde_json::Value::String(sub));
    }
    if let Some(uri) = args.redirect_uri {
        body.insert("redirect_uri".to_owned(), serde_json::Value::String(uri));
    }
    if let Some(cid) = args.client_id {
        body.insert("client_id".to_owned(), serde_json::Value::String(cid));
    }
    if let Some(csec) = args.client_secret {
        body.insert("client_secret".to_owned(), serde_json::Value::String(csec));
    }
    if let Some(sc) = args.scopes {
        body.insert("scopes".to_owned(), serde_json::Value::String(sc));
    }

    let resp = admin
        .post_json(
            &format!("/__admin/sources/{source}/connect/start"),
            &serde_json::Value::Object(body),
        )
        .await?;

    if args.json {
        println!("{}", serde_json::to_string_pretty(&resp)?);
        return Ok(());
    }

    let auth_url = resp["authorizeUrl"]
        .as_str()
        .context("server response missing `authorizeUrl`")?;
    let state_id = resp["state"].as_str().unwrap_or("");
    let s = TermStyle::for_stdout();

    println!();
    println!("{}", s.header("tacive connect", &s.cyan(&source)));
    println!();
    println!("{}", s.kv("Authorize", &s.underline_cyan(auth_url)));
    if !state_id.is_empty() {
        println!("{}", s.kv("State", &s.dim(state_id)));
    }
    println!();

    if !args.no_open && try_open_browser(auth_url) {
        println!(
            "  {} Opened browser. Complete consent to seal OAuth2 grant in Vault.",
            s.ok()
        );
    } else {
        println!(
            "  {} Open the URL above to complete consent and seal the grant.",
            s.arrow()
        );
    }
    println!();

    Ok(())
}

fn try_open_browser(url: &str) -> bool {
    let trimmed = url.trim();
    if trimmed.starts_with('-') {
        return false;
    }
    let Ok(parsed) = reqwest::Url::parse(trimmed) else {
        return false;
    };
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none_or(str::is_empty) {
        return false;
    }
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("open")
            .arg(trimmed)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .is_ok()
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        std::process::Command::new("xdg-open")
            .arg(trimmed)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .is_ok()
    }
    #[cfg(not(unix))]
    {
        let _ = trimmed;
        false
    }
}
