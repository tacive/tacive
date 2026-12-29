//! `tacive cloud tunnel` — outbound-only private VPC/host tunnel connecting to `tacive-cloud`.

pub mod client;
pub mod executor;
#[cfg(test)]
mod tests;

use std::fmt;
use std::path::PathBuf;
use std::sync::{Arc, Once};

use clap::Args;
use tacive_core::tunnel::{HostPattern, IpNet, TunnelGuardrails};
use tokio::sync::watch;

static RUSTLS_INIT: Once = Once::new();

pub const DEFAULT_TUNNEL_WS_URL: &str = "wss://tunnels.tacive.cloud/v1/connect";

#[derive(Args, Clone)]
pub struct TunnelArgs {
    /// Tunnel authentication token (`ttn_live_...`, or `TACIVE_TUNNEL_TOKEN`).
    #[arg(long)]
    pub token: Option<String>,

    /// Control-plane WebSocket endpoint (or `TACIVE_CLOUD_URL`).
    #[arg(long)]
    pub url: Option<String>,

    /// Optional stable replica identifier shown in status and logs (or `TACIVE_REPLICA_ID`).
    #[arg(long)]
    pub replica_id: Option<String>,

    /// Comma-separated allowed upstream hosts (or `TACIVE_ALLOW_HOSTS`).
    #[arg(long, value_delimiter = ',')]
    pub allow_hosts: Vec<String>,

    /// Comma-separated allowed upstream CIDRs (or `TACIVE_ALLOW_CIDRS`).
    #[arg(long, value_delimiter = ',')]
    pub allow_cidrs: Vec<String>,

    /// Allow connecting to loopback targets (`127.0.0.1`, `::1`, `localhost`, or `TACIVE_ALLOW_LOOPBACK=true`).
    #[arg(long)]
    pub allow_loopback: bool,

    /// Hard read-only ceiling enforced locally regardless of cloud policy (or `TACIVE_READ_ONLY=true`).
    #[arg(long)]
    pub read_only: bool,

    /// Opt in to resolving `aws-secretsmanager:` and `gcp-secretmanager:` secret references using this replica's cloud identity (or `TACIVE_ALLOW_CLOUD_SECRETS=true`).
    #[arg(long)]
    pub allow_cloud_secrets: bool,

    /// Opt in to signing outbound HTTP requests using this replica's ambient AWS IAM / GCP Workload Identity; requires `--allow-hosts` (or `TACIVE_ALLOW_CLOUD_IDENTITY=true`).
    #[arg(long)]
    pub allow_cloud_identity: bool,

    /// Optional PEM CA certificate bundle trusted for internal HTTPS/MCP targets (or `TACIVE_CA_CERT_FILE`).
    #[arg(long)]
    pub ca_cert_file: Option<PathBuf>,

    /// Comma-separated enabled tunnel capabilities (or `TACIVE_CAPABILITIES`, default `postgres,mysql,http,mcp`).
    #[arg(long, value_delimiter = ',')]
    pub capabilities: Vec<String>,

    /// Maximum concurrent requests accepted by this replica (or `TACIVE_MAX_IN_FLIGHT`, default `64`).
    #[arg(long)]
    pub max_in_flight: Option<u32>,
}

impl TunnelArgs {
    fn resolved_token(&self) -> Option<String> {
        self.token
            .clone()
            .or_else(|| std::env::var("TACIVE_TUNNEL_TOKEN").ok())
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
    }

    fn resolved_url(&self) -> String {
        self.url
            .clone()
            .or_else(|| std::env::var("TACIVE_CLOUD_URL").ok())
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_TUNNEL_WS_URL.to_owned())
    }

    fn resolved_replica_id(&self) -> String {
        self.replica_id
            .clone()
            .or_else(|| std::env::var("TACIVE_REPLICA_ID").ok())
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(default_replica_id)
    }

    fn resolved_allow_hosts(&self) -> Vec<String> {
        if !self.allow_hosts.is_empty() {
            return self.allow_hosts.clone();
        }
        split_env_csv("TACIVE_ALLOW_HOSTS")
    }

    fn resolved_allow_cidrs(&self) -> Vec<String> {
        if !self.allow_cidrs.is_empty() {
            return self.allow_cidrs.clone();
        }
        split_env_csv("TACIVE_ALLOW_CIDRS")
    }

    fn resolved_allow_loopback(&self) -> bool {
        self.allow_loopback || env_bool("TACIVE_ALLOW_LOOPBACK")
    }

    fn resolved_read_only(&self) -> bool {
        self.read_only || env_bool("TACIVE_READ_ONLY")
    }

    fn resolved_allow_cloud_secrets(&self) -> bool {
        self.allow_cloud_secrets || env_bool("TACIVE_ALLOW_CLOUD_SECRETS")
    }

    fn resolved_allow_cloud_identity(&self) -> bool {
        self.allow_cloud_identity || env_bool("TACIVE_ALLOW_CLOUD_IDENTITY")
    }

    fn resolved_ca_cert_file(&self) -> Option<PathBuf> {
        self.ca_cert_file.clone().or_else(|| {
            std::env::var("TACIVE_CA_CERT_FILE")
                .ok()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
        })
    }

    fn resolved_capabilities(&self) -> Vec<String> {
        let list = if !self.capabilities.is_empty() {
            self.capabilities.clone()
        } else {
            let from_env = split_env_csv("TACIVE_CAPABILITIES");
            if from_env.is_empty() {
                vec![
                    "postgres".to_owned(),
                    "mysql".to_owned(),
                    "http".to_owned(),
                    "mcp".to_owned(),
                    #[cfg(feature = "files")]
                    "files".to_owned(),
                ]
            } else {
                from_env
            }
        };
        list.into_iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect()
    }

    fn resolved_max_in_flight(&self) -> u32 {
        self.max_in_flight
            .or_else(|| {
                std::env::var("TACIVE_MAX_IN_FLIGHT")
                    .ok()
                    .and_then(|v| v.trim().parse::<u32>().ok())
            })
            .unwrap_or(64)
            .max(1)
    }
}

fn split_env_csv(name: &str) -> Vec<String> {
    std::env::var(name)
        .ok()
        .map(|raw| {
            raw.split(',')
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

fn env_bool(name: &str) -> bool {
    std::env::var(name).ok().is_some_and(|v| {
        matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    })
}

impl fmt::Debug for TunnelArgs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TunnelArgs")
            .field("token", &"[REDACTED]")
            .field("url", &self.resolved_url())
            .field("replica_id", &self.replica_id)
            .field("allow_hosts", &self.resolved_allow_hosts())
            .field("allow_cidrs", &self.resolved_allow_cidrs())
            .field("allow_loopback", &self.resolved_allow_loopback())
            .field("read_only", &self.resolved_read_only())
            .field("allow_cloud_secrets", &self.resolved_allow_cloud_secrets())
            .field(
                "allow_cloud_identity",
                &self.resolved_allow_cloud_identity(),
            )
            .field("ca_cert_file", &self.resolved_ca_cert_file())
            .field("capabilities", &self.resolved_capabilities())
            .field("max_in_flight", &self.resolved_max_in_flight())
            .finish()
    }
}

pub fn init_rustls_provider() {
    RUSTLS_INIT.call_once(|| {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

pub fn build_guardrails(args: &TunnelArgs) -> anyhow::Result<TunnelGuardrails> {
    let mut allow_hosts = Vec::new();
    for raw in args.resolved_allow_hosts() {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            allow_hosts.push(HostPattern::parse(trimmed).map_err(anyhow::Error::msg)?);
        }
    }

    let mut allow_cidrs = Vec::new();
    for raw in args.resolved_allow_cidrs() {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            allow_cidrs.push(IpNet::parse(trimmed).map_err(anyhow::Error::msg)?);
        }
    }

    let allow_cloud_secrets = args.resolved_allow_cloud_secrets();
    let allow_cloud_identity = args.resolved_allow_cloud_identity();
    if allow_cloud_identity && allow_hosts.is_empty() {
        anyhow::bail!(
            "`--allow-cloud-identity` (`TACIVE_ALLOW_CLOUD_IDENTITY=true`) requires an explicit `--allow-hosts` (`TACIVE_ALLOW_HOSTS`) allowlist"
        );
    }

    let capabilities = args.resolved_capabilities();
    anyhow::ensure!(
        !capabilities.is_empty(),
        "at least one tunnel capability must be enabled"
    );

    let ca_cert_file = args.resolved_ca_cert_file();
    if let Some(ca_path) = &ca_cert_file {
        let _ = tacive_core::tunnel::load_ca_certificates(ca_path).map_err(anyhow::Error::msg)?;
    }

    Ok(TunnelGuardrails {
        allow_hosts,
        allow_cidrs,
        allow_loopback: args.resolved_allow_loopback(),
        read_only: args.resolved_read_only(),
        allow_cloud_secrets,
        allow_cloud_identity,
        capabilities,
        ca_cert_file,
        max_in_flight: args.resolved_max_in_flight(),
    })
}

pub fn default_replica_id() -> String {
    let host = std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .unwrap_or_else(|_| "tunnel".to_owned());
    let clean_host: String = host
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(32)
        .collect();
    let suffix = &uuid::Uuid::new_v4().simple().to_string()[..6];
    let prefix = if clean_host.is_empty() {
        "tunnel"
    } else {
        clean_host.as_str()
    };
    format!("{prefix}-{suffix}")
}

pub async fn run_tunnel(args: TunnelArgs) -> anyhow::Result<()> {
    init_rustls_provider();

    let token = args.resolved_token().ok_or_else(|| {
        anyhow::anyhow!("tunnel token required: pass `--token` or set `TACIVE_TUNNEL_TOKEN`")
    })?;
    let raw_url = args.resolved_url();
    let parsed_url = url::Url::parse(&raw_url)
        .map_err(|e| anyhow::anyhow!("invalid tunnel URL `{raw_url}`: {e}"))?;
    anyhow::ensure!(
        matches!(parsed_url.scheme(), "ws" | "wss"),
        "tunnel URL `{raw_url}` must use ws:// or wss://"
    );

    let guardrails = Arc::new(build_guardrails(&args)?);
    let replica_id = args.resolved_replica_id();

    let executor = Arc::new(executor::TunnelExecutor::new(Arc::clone(&guardrails))?);
    let executor_sweep = Arc::clone(&executor);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(60));
        loop {
            interval.tick().await;
            executor_sweep.evict_idle_pools().await;
        }
    });

    tokio::spawn(async move {
        wait_for_shutdown_signal().await;
        eprintln!("[tacive-tunnel] Shutdown signal received; draining active requests...");
        let _ = shutdown_tx.send(true);
    });

    let cfg = client::TunnelClientConfig {
        url: parsed_url.to_string(),
        token,
        replica_id,
        tunnel_version: env!("CARGO_PKG_VERSION").to_owned(),
        guardrails,
    };

    if std::io::IsTerminal::is_terminal(&std::io::stderr()) {
        let s = crate::term::TermStyle::for_stderr();
        let endpoint_desc = if parsed_url.scheme() == "wss" {
            format!(
                "{}  {}",
                s.underline_cyan(&cfg.url),
                s.dim("(outbound TLS)")
            )
        } else {
            s.underline_cyan(&cfg.url)
        };
        let mut allow_parts: Vec<String> = args
            .resolved_allow_hosts()
            .into_iter()
            .map(|h| h.trim().to_owned())
            .filter(|h| !h.is_empty())
            .collect();
        for c in args.resolved_allow_cidrs() {
            let trimmed = c.trim();
            if !trimmed.is_empty() {
                allow_parts.push(trimmed.to_owned());
            }
        }
        if cfg.guardrails.allow_loopback {
            allow_parts.push("loopback".to_owned());
        }
        let allowlist_desc = if allow_parts.is_empty() {
            "none (deny all)".to_owned()
        } else {
            allow_parts.join(", ")
        };
        let ceiling_desc = if cfg.guardrails.read_only {
            s.green("read-only enforced locally")
        } else {
            "read-write (cloud policy enforced)".to_owned()
        };

        eprintln!();
        eprintln!(
            "{}",
            s.header(
                "tacive cloud tunnel",
                &s.cyan(&format!("v{}", cfg.tunnel_version))
            )
        );
        eprintln!();
        eprintln!("{}", s.kv("Endpoint", &endpoint_desc));
        eprintln!("{}", s.kv("Replica", &s.bold(&cfg.replica_id)));
        eprintln!("{}", s.kv("Allowlist", &allowlist_desc));
        eprintln!("{}", s.kv("Ceiling", &ceiling_desc));
        eprintln!(
            "{}",
            s.kv("Capabilities", &cfg.guardrails.capabilities.join(", "))
        );
        if cfg.guardrails.allow_cloud_secrets || cfg.guardrails.allow_cloud_identity {
            let mut cloud_opts = Vec::new();
            if cfg.guardrails.allow_cloud_secrets {
                cloud_opts.push("cloud secrets");
            }
            if cfg.guardrails.allow_cloud_identity {
                cloud_opts.push("cloud identity");
            }
            eprintln!("{}", s.kv("Cloud", &s.cyan(&cloud_opts.join(", "))));
        }
        eprintln!();
        eprintln!("  {} Stop: {}", s.arrow(), s.dim("Ctrl+C"));
        eprintln!();
    } else {
        eprintln!(
            "[tacive-tunnel] Starting v{} (replica={}, capabilities={}, read_only={}, cloud_secrets={}, cloud_identity={}, url={})",
            cfg.tunnel_version,
            cfg.replica_id,
            cfg.guardrails.capabilities.join(","),
            cfg.guardrails.read_only,
            cfg.guardrails.allow_cloud_secrets,
            cfg.guardrails.allow_cloud_identity,
            cfg.url
        );
    }

    client::run_tunnel_loop(cfg, executor, shutdown_rx).await
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = sigterm {
                    let _ = s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
