//! `tacive` CLI: bootstrap workspaces (`tacive init`), run the standalone source
//! runtime (`tacive serve`), launch the live terminal monitor (`tacive top`),
//! interactively configure sources (`tacive add`), connect OAuth flows (`tacive connect`),
//! explain Mini-IAM policies (`tacive explain`), pin MCP tools (`tacive mcp pin`),
//! generate workspace agent instructions (`tacive agents`),
//! inspect runtime health & logs (`tacive status`, `tacive logs`),
//! operate `tacive-cloud` (`tacive cloud`), generate shell completions (`tacive completions`),
//! validate configs (`tacive check`), generate keys (`tacive keygen`), mint `tc_at_`
//! tokens (`tacive token`), self-update (`tacive update`), or inspect connectors (`tacive connectors`).

mod admin_client;
mod agents;
mod cloud_client;
mod cloud_cmd;
mod completions;
mod connect;
mod explain;
mod init;
mod mcp_cmd;
mod ops;
mod prompt;
mod term;
#[cfg(feature = "tui")]
mod top;
#[cfg(feature = "cloud")]
mod tunnel;
mod update;
mod wizard;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use clap::{CommandFactory, Parser, Subcommand};
use ed25519_dalek::SigningKey;
use ring::rand::{SecureRandom, SystemRandom};
use tacive_core::auth::{ACCESS_TOKEN_PREFIX, AccessTokenClaims, mint_access_token};
use tacive_core::governor::now_ms;
use tacive_core::{ConnectorRegistry, ResolverMode, TaciveConfig, build_router};
use uuid::Uuid;

use agents::{AgentsArgs, run_agents};
use cloud_cmd::{CloudCommand, run_cloud};
use completions::{CompletionsArgs, run_completions};
use connect::{ConnectArgs, run_connect};
use explain::{ExplainArgs, run_explain};
use init::{InitArgs, load_dotenv_if_present, run_init};
#[cfg(feature = "tui")]
use mcp_cmd::McpPinArgs;
use mcp_cmd::{McpCommand, run_mcp};
use ops::{LogsArgs, StatusArgs, run_logs, run_status};
#[cfg(feature = "tui")]
use prompt::SelectOption;
#[cfg(feature = "tui")]
use top::{TopArgs, run_top};
use update::{UpdateArgs, run_update};
use wizard::{AddArgs, generate_ed25519_pair, run_add, run_add_preselected};

const CLI_AFTER_LONG_HELP: &str = "\
tacive Cloud:
  tacive cloud login                                          Authenticate with a Control API token
  tacive cloud sources list                                   List cloud sources
  tacive cloud tunnel                                         Connect private VPC/local services

Non-Interactive / Agent Setup:
  1. tacive init --yes                                        Create .env (0600), tacive.toml, and .gitignore
  2. tacive connectors --json                                 Inspect connector slugs, settings, and secret fields
  3. Edit tacive.toml using *_env for secrets, then validate: tacive check --json
  4. tacive explain -s <id> -a <act> -r <res> --json          Dry-run Mini-IAM policy checks (exits 2 on deny)
  5. tacive agents --write                                    Sync AGENTS.md / CLAUDE.md / Copilot instructions
  6. tacive serve  (HTTP + POST /mcp)  or  tacive mcp serve   (stdio MCP for agent harnesses)

Docs:
  CLI home:     https://tacive.com/cli
  Agent setup:  https://github.com/tacive/tacive/blob/main/docs/agents.md
  Config & CLI: https://github.com/tacive/tacive/blob/main/docs/configuration.md
  Auth & IAM:   https://github.com/tacive/tacive/blob/main/docs/auth-and-policies.md
  Protocols:    https://github.com/tacive/tacive/blob/main/docs/protocols.md
  Connectors:   https://github.com/tacive/tacive/blob/main/docs/connectors-and-sidecars.md";

#[derive(Parser)]
#[command(
    name = "tacive",
    version,
    about = "tacive source runtime and CLI",
    after_long_help = CLI_AFTER_LONG_HELP
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Initialize a workspace with tacive.toml, .env secrets, and .gitignore entries.
    Init(InitArgs),
    /// Start the tacive HTTP source runtime (and Streamable HTTP `/mcp` server) from a TOML config file.
    Serve {
        /// Path to the tacive TOML configuration file.
        #[arg(short, long, default_value = "tacive.toml")]
        config: PathBuf,
        /// Optional listen address override (e.g. 127.0.0.1:8080).
        #[arg(short, long)]
        listen: Option<String>,
        /// Disable the built-in Streamable HTTP MCP endpoint (/mcp), which is enabled by default.
        #[arg(long)]
        no_mcp: bool,
    },
    /// Open the live terminal dashboard (`tacive top`) connected to `/__admin/*` and `/live`.
    #[cfg(feature = "tui")]
    Top(TopArgs),
    /// Live terminal dashboard (disabled in this build; rebuild with --features tui).
    #[cfg(not(feature = "tui"))]
    Top,
    /// Check live health and Governor snapshots for a running tacive gateway.
    Status(StatusArgs),
    /// Query recent access logs from a running tacive gateway.
    Logs(LogsArgs),
    /// Connect and operate resources in `tacive-cloud` (login, sources, sessions, tunnels, api).
    Cloud {
        #[command(subcommand)]
        action: CloudCommand,
    },
    /// Interactively walk through configuring a new source and save it to tacive.toml.
    Add(AddArgs),
    /// Start an OAuth 2.0 Connect PKCE consent flow for a configured source.
    Connect(ConnectArgs),
    /// Dry-run Mini-IAM policy evaluation offline (TOML) or live (`--url`).
    Explain(ExplainArgs),
    /// Run the stdio MCP server (`tacive mcp serve`) or pin upstream MCP tool schemas (`tacive mcp pin`).
    Mcp {
        #[command(subcommand)]
        action: McpCommand,
    },
    /// Validate a tacive TOML config (connectors, sources, sidecars, policies, limits).
    Check {
        /// Path to the tacive TOML configuration file.
        #[arg(short, long, default_value = "tacive.toml")]
        config: PathBuf,
        /// Output validation summary as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Generate, sync, or verify workspace agent instructions (AGENTS.md, CLAUDE.md, Copilot).
    Agents(AgentsArgs),
    /// Self-update the tacive CLI binary from GitHub Releases.
    Update(UpdateArgs),
    /// Generate shell completion scripts for bash, zsh, fish, or PowerShell.
    Completions(CompletionsArgs),
    /// Generate Ed25519 token signing keys or an AES-256-GCM Vault master key.
    Keygen {
        /// Generate a 32-byte AES-256-GCM master key (for `TACIVE_CREDENTIALS_KEY`) instead of an Ed25519 pair.
        #[arg(long)]
        credentials_key: bool,
        /// Key ID (`kid`) for generated Ed25519 token signing keys.
        #[arg(long)]
        kid: Option<String>,
        /// Output JSON instead of human-readable snippets.
        #[arg(long)]
        json: bool,
    },
    /// Mint signed Ed25519 caller access tokens (`tc_at_...`).
    Token {
        #[command(subcommand)]
        action: TokenCommand,
    },
    /// List official and declarative connectors available to this build.
    Connectors {
        /// Optional directory of declarative *.toml connector files.
        #[arg(short, long)]
        dir: Option<PathBuf>,
        /// Browse connectors interactively with arrow keys and search.
        #[arg(short, long)]
        interactive: bool,
        /// Output full ConnectorManifest JSON.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum TokenCommand {
    /// Sign a `tc_at_` access token for a configured source.
    Mint {
        /// Target source ID configured in tacive.
        #[arg(short, long)]
        source: Option<String>,
        /// Base64/base64url-encoded 32-byte Ed25519 private seed (from `tacive keygen`).
        #[arg(short = 'k', long)]
        private_key: Option<String>,
        /// Config TOML path used when selecting a source interactively.
        #[arg(short, long, default_value = "tacive.toml")]
        config: PathBuf,
        /// Key ID (`kid`) matching the source's `token_keys` entry.
        #[arg(long, default_value = "k1")]
        kid: String,
        /// Caller subject (`sub`), used for per-user OAuth2/cache isolation and logging.
        #[arg(long)]
        subject: Option<String>,
        /// Key ID claim (`key_id`).
        #[arg(long)]
        key_id: Option<String>,
        /// Human label claim (`key_label`).
        #[arg(long)]
        key_label: Option<String>,
        /// Restrict token to read-only operations across HTTP/SQL/MCP.
        #[arg(long)]
        read_only: bool,
        /// Token lifetime in seconds from now (defaults to 3600).
        #[arg(long)]
        ttl_secs: Option<u64>,
        /// Principal grant selector (repeatable, e.g. `--principal group:ops`).
        #[arg(long = "principal")]
        principals: Vec<String>,
        /// Limiting `via` grant selector (repeatable, e.g. `--via connector:mcp`).
        #[arg(long)]
        via: Vec<String>,
        /// Inline shorthand allow rule (repeatable, e.g. `--allow "GET /v1/*"`).
        #[arg(long)]
        allow: Vec<String>,
        /// Output JSON with token metadata.
        #[arg(long)]
        json: bool,
    },
}

fn main() {
    let cli = Cli::parse();
    let env_dir = resolve_env_dir(cli.command.as_ref());
    load_dotenv_if_present(&env_dir);

    if let Some(Command::Serve { config, listen, .. }) = &cli.command
        && config == std::path::Path::new("tacive.toml")
        && !config.exists()
        && prompt::is_interactive_tty()
    {
        match prompt::with_prompter(|p| {
            p.confirm(
                "No tacive.toml found in this directory. Initialize workspace now?",
                true,
            )
        }) {
            Ok(true) => {
                if let Err(err) = run_init(InitArgs {
                    dir: PathBuf::from("."),
                    listen: listen
                        .clone()
                        .unwrap_or_else(|| "127.0.0.1:8080".to_owned()),
                    no_playground: false,
                    force: false,
                    yes: true,
                }) {
                    term::print_error(&err);
                    std::process::exit(1);
                }
                load_dotenv_if_present(std::path::Path::new("."));
            }
            Ok(false) => {
                term::print_error(&anyhow::anyhow!(
                    "tacive.toml not found — run `tacive init` first"
                ));
                std::process::exit(1);
            }
            Err(err) => {
                term::print_error(&err);
                std::process::exit(1);
            }
        }
    }

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            term::print_error(&err.into());
            std::process::exit(1);
        }
    };
    let res = match cli.command {
        Some(cmd) => rt.block_on(run_cli(cmd)),
        None => rt.block_on(run_root_entry()),
    };
    if let Err(err) = res {
        term::print_error(&err);
        std::process::exit(1);
    }
}

fn resolve_env_dir(command: Option<&Command>) -> PathBuf {
    let from_config = |path: &PathBuf| -> PathBuf {
        match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
            _ => PathBuf::from("."),
        }
    };
    match command {
        Some(Command::Init(args)) => args.dir.clone(),
        Some(Command::Serve { config, .. }) | Some(Command::Check { config, .. }) => {
            from_config(config)
        }
        Some(Command::Add(args)) => from_config(&args.config),
        Some(Command::Agents(args)) => from_config(&args.config),
        Some(Command::Explain(args)) => from_config(&args.config),
        Some(Command::Connect(args)) => from_config(&args.config),
        Some(Command::Token {
            action: TokenCommand::Mint { config, .. },
        }) => from_config(config),
        Some(Command::Mcp {
            action: McpCommand::Serve(args),
        }) if args.standalone => from_config(&args.config),
        _ => PathBuf::from("."),
    }
}

async fn run_root_entry() -> anyhow::Result<()> {
    #[cfg(feature = "tui")]
    if prompt::is_interactive_tty() {
        return run_command_palette().await;
    }
    Cli::command().print_help()?;
    println!();
    Ok(())
}

#[cfg(feature = "tui")]
async fn run_command_palette() -> anyhow::Result<()> {
    let has_config = std::path::Path::new("tacive.toml").is_file();
    let s = term::TermStyle::for_stderr();
    let badge = if has_config {
        s.status_on("tacive.toml detected")
    } else {
        s.dim("no tacive.toml yet")
    };

    eprintln!();
    eprintln!(
        "{}",
        s.header(&format!("tacive v{}", env!("CARGO_PKG_VERSION")), &badge)
    );
    eprintln!();

    let mut items = vec![
        SelectOption {
            value: "serve".to_owned(),
            label: "Start HTTP gateway + /mcp server".to_owned(),
            badge: Some("runtime".to_owned()),
            detail: Some("Run tacive serve in the foreground".to_owned()),
        },
        SelectOption {
            value: "top".to_owned(),
            label: "Open live terminal telemetry dashboard".to_owned(),
            badge: Some("tui".to_owned()),
            detail: Some("Monitor Governor slots, queue depth, and live access logs".to_owned()),
        },
        SelectOption {
            value: "status".to_owned(),
            label: "Inspect local gateway health & slots".to_owned(),
            badge: Some("ops".to_owned()),
            detail: Some("Check /__admin/health and per-source Governor stats".to_owned()),
        },
        SelectOption {
            value: "logs".to_owned(),
            label: "Query recent local access logs".to_owned(),
            badge: Some("ops".to_owned()),
            detail: Some("View the latest requests from /__admin/logs/recent".to_owned()),
        },
        SelectOption {
            value: "cloud status".to_owned(),
            label: "Check tacive Cloud connection & org".to_owned(),
            badge: Some("cloud".to_owned()),
            detail: Some("Verify Control API credentials and active organization".to_owned()),
        },
        SelectOption {
            value: "add".to_owned(),
            label: "Add an API, database, MCP, or sidecar source".to_owned(),
            badge: Some("wizard".to_owned()),
            detail: Some("Search 18 connectors and save validated TOML".to_owned()),
        },
        SelectOption {
            value: "check".to_owned(),
            label: "Validate tacive.toml configuration".to_owned(),
            badge: Some("config".to_owned()),
            detail: Some("Check connectors, policies, sidecars, and limits offline".to_owned()),
        },
        SelectOption {
            value: "explain".to_owned(),
            label: "Dry-run a Mini-IAM policy check".to_owned(),
            badge: Some("policy".to_owned()),
            detail: Some("Interactively test HTTP, SQL, or MCP permissions".to_owned()),
        },
        SelectOption {
            value: "connect".to_owned(),
            label: "Connect an OAuth 2.0 PKCE source".to_owned(),
            badge: Some("oauth".to_owned()),
            detail: Some("Launch browser consent and seal grant in Vault".to_owned()),
        },
        SelectOption {
            value: "mcp pin".to_owned(),
            label: "Inspect & pin upstream MCP tool schemas".to_owned(),
            badge: Some("mcp".to_owned()),
            detail: Some("Interactive checklist generating strict pinned_tools TOML".to_owned()),
        },
        SelectOption {
            value: "agents".to_owned(),
            label: "Generate or sync workspace agent instructions".to_owned(),
            badge: Some("agents".to_owned()),
            detail: Some("Update AGENTS.md, CLAUDE.md, or Copilot instructions".to_owned()),
        },
        SelectOption {
            value: "update".to_owned(),
            label: "Update tacive CLI binary".to_owned(),
            badge: Some("release".to_owned()),
            detail: Some("Check or install the latest verified GitHub Release".to_owned()),
        },
        SelectOption {
            value: "token mint".to_owned(),
            label: "Mint a signed tc_at_ caller token".to_owned(),
            badge: Some("auth".to_owned()),
            detail: Some("Interactive source & Ed25519 key token generator".to_owned()),
        },
        SelectOption {
            value: "keygen".to_owned(),
            label: "Generate Ed25519 or Vault master keys".to_owned(),
            badge: Some("keys".to_owned()),
            detail: Some("Create tc_at_ signing keypairs or TACIVE_CREDENTIALS_KEY".to_owned()),
        },
        SelectOption {
            value: "connectors".to_owned(),
            label: "Browse all built-in & bundled connectors".to_owned(),
            badge: Some("catalog".to_owned()),
            detail: Some("Search connectors and jump straight into `tacive add`".to_owned()),
        },
        SelectOption {
            value: "init".to_owned(),
            label: "Initialize a new tacive workspace".to_owned(),
            badge: Some("setup".to_owned()),
            detail: Some("Generate .env (0600), tacive.toml, and .gitignore".to_owned()),
        },
    ];

    if !has_config {
        let init_item = items.pop().unwrap();
        items.insert(0, init_item);
    }

    let picked =
        prompt::with_prompter(|p| p.select("What would you like to do?", &items, true, None))?;
    match items[picked].value.as_str() {
        "init" => run_cli(Command::Init(InitArgs::default_for_cli())).await,
        "serve" => {
            run_cli(Command::Serve {
                config: PathBuf::from("tacive.toml"),
                listen: None,
                no_mcp: false,
            })
            .await
        }
        "top" => run_cli(Command::Top(TopArgs::default_for_cli())).await,
        "status" => run_cli(Command::Status(StatusArgs::default_for_cli())).await,
        "logs" => run_cli(Command::Logs(LogsArgs::default_for_cli())).await,
        "cloud status" => {
            run_cli(Command::Cloud {
                action: CloudCommand::Status(cloud_cmd::CloudStatusArgs::default_for_cli()),
            })
            .await
        }
        "add" => run_cli(Command::Add(AddArgs::default_for_cli())).await,
        "check" => {
            run_cli(Command::Check {
                config: PathBuf::from("tacive.toml"),
                json: false,
            })
            .await
        }
        "explain" => run_cli(Command::Explain(ExplainArgs::default_for_cli())).await,
        "connect" => run_cli(Command::Connect(ConnectArgs::default_for_cli())).await,
        "mcp pin" => {
            run_cli(Command::Mcp {
                action: McpCommand::Pin(McpPinArgs::default_for_cli()),
            })
            .await
        }
        "agents" => run_cli(Command::Agents(AgentsArgs::default_for_cli())).await,
        "update" => run_cli(Command::Update(UpdateArgs::default_for_cli())).await,
        "token mint" => {
            run_cli(Command::Token {
                action: TokenCommand::Mint {
                    source: None,
                    private_key: None,
                    config: PathBuf::from("tacive.toml"),
                    kid: "k1".to_owned(),
                    subject: None,
                    key_id: None,
                    key_label: None,
                    read_only: false,
                    ttl_secs: None,
                    principals: Vec::new(),
                    via: Vec::new(),
                    allow: Vec::new(),
                    json: false,
                },
            })
            .await
        }
        "keygen" => {
            run_cli(Command::Keygen {
                credentials_key: false,
                kid: None,
                json: false,
            })
            .await
        }
        "connectors" => {
            run_cli(Command::Connectors {
                dir: Some(PathBuf::from("./connectors")),
                interactive: true,
                json: false,
            })
            .await
        }
        _ => Ok(()),
    }
}

async fn run_cli(cmd: Command) -> anyhow::Result<()> {
    match cmd {
        Command::Init(args) => run_init(args),
        Command::Agents(args) => run_agents(args),
        Command::Update(args) => run_update(args).await,
        Command::Completions(args) => {
            let root = Cli::command();
            run_completions(args, &root)
        }
        Command::Status(args) => run_status(args).await,
        Command::Logs(args) => run_logs(args).await,
        Command::Serve {
            config,
            listen,
            no_mcp,
        } => {
            if !config.exists() {
                anyhow::bail!("{} not found — run `tacive init` first", config.display());
            }
            let mut cfg = TaciveConfig::from_file(&config)?;
            if no_mcp {
                cfg.mcp.enabled = false;
            }
            let bind_addr = listen.as_deref().unwrap_or(&cfg.listen).to_owned();
            let base_dir = config.parent();
            let state = cfg.build_state(base_dir, None).await?;
            let source_ids = state.sources.ids();
            let sidecar_summaries = state.sidecars.summaries();
            let capacity_groups = state.capacity.list_snapshots().await;
            let listener = tokio::net::TcpListener::bind(&bind_addr).await?;
            let local_addr = listener.local_addr()?;

            let s = term::TermStyle::for_stderr();
            let resolver_desc = match &state.resolver {
                ResolverMode::Path => "path (/<source>/<path>)".to_owned(),
                ResolverMode::Subdomain { suffix } => format!("subdomain (*.{suffix})"),
            };

            let gateway_url = format!("http://{local_addr}");
            let mcp_url = format!("{gateway_url}/mcp");

            eprintln!();
            eprintln!(
                "{}",
                s.header(
                    &format!("tacive v{}", env!("CARGO_PKG_VERSION")),
                    &s.status_on("ready")
                )
            );
            eprintln!();
            eprintln!("{}", s.kv("Gateway", &s.underline_cyan(&gateway_url)));
            if cfg.mcp.enabled {
                eprintln!(
                    "{}",
                    s.kv(
                        "MCP",
                        &format!(
                            "{}  {}  {}",
                            s.cyan(&mcp_url),
                            s.status_on("enabled"),
                            s.dim("(--no-mcp to disable)")
                        )
                    )
                );
            } else {
                eprintln!("{}", s.kv("MCP", &s.status_off("disabled")));
            }
            if state.admin_token.is_some() {
                eprintln!(
                    "{}",
                    s.kv(
                        "Admin",
                        &format!("/__admin/* · /healthz  {}", s.status_on("enabled"))
                    )
                );
            } else {
                eprintln!(
                    "{}",
                    s.kv("Admin", &s.status_off("disabled (no admin token)"))
                );
            }
            eprintln!("{}", s.kv("Resolver", &resolver_desc));
            let logs_desc = if let Some(store) = &state.log_store {
                let bytes = store.max_file_bytes();
                let size_str = if bytes >= 1024 * 1024 && bytes.is_multiple_of(1024 * 1024) {
                    format!("{} MiB", bytes / (1024 * 1024))
                } else {
                    format!("{} KiB", bytes / 1024)
                };
                let stdout_str = if cfg.logs.stdout { " + stdout" } else { "" };
                format!(
                    "{} ({} × {}{stdout_str})",
                    store.path().display(),
                    size_str,
                    store.max_files(),
                )
            } else if cfg.logs.stdout {
                "stdout (jsonl · in-memory ring 256)".to_owned()
            } else {
                "disabled (in-memory ring 256)".to_owned()
            };
            eprintln!("{}", s.kv("Logs", &logs_desc));

            eprintln!();
            eprintln!("  {}", s.bold(&format!("Sources ({})", source_ids.len())));
            if source_ids.is_empty() {
                eprintln!("    {}", s.dim("none configured (run `tacive add`)"));
            } else {
                for id in &source_ids {
                    let (kind, conn) = state.sources.get(id).map_or(("unknown", None), |src| {
                        (src.handler.manifest().kind, src.connector_slug.clone())
                    });
                    let conn_note = conn
                        .as_deref()
                        .map(|c| format!("  {}", s.dim(c)))
                        .unwrap_or_default();
                    eprintln!(
                        "    {} {} {}{}",
                        s.green("●"),
                        s.bold(&format!("{id:<18}")),
                        s.cyan(&format!("{kind:<10}")),
                        conn_note
                    );
                }
            }
            if !sidecar_summaries.is_empty() {
                eprintln!();
                eprintln!(
                    "  {}",
                    s.bold(&format!("Sidecars ({})", sidecar_summaries.len()))
                );
                for sc in &sidecar_summaries {
                    eprintln!(
                        "    {} {} {}",
                        s.green("●"),
                        s.bold(&format!("{:<18}", sc.name)),
                        s.dim(sc.mode.as_str())
                    );
                }
            }
            if !capacity_groups.is_empty() {
                eprintln!();
                eprintln!(
                    "  {}",
                    s.bold(&format!("Capacity ({} groups)", capacity_groups.len()))
                );
            }
            eprintln!();
            eprintln!(
                "  {} Monitor: {}  ·  Stop: {}",
                s.arrow(),
                s.cyan("tacive top"),
                s.dim("Ctrl+C")
            );
            eprintln!();

            let router = build_router(Arc::clone(&state));
            axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(shutdown_signal())
            .await?;
            state.flush_logs().await;
            Ok(())
        }
        #[cfg(feature = "tui")]
        Command::Top(args) => run_top(args).await,
        #[cfg(not(feature = "tui"))]
        Command::Top => anyhow::bail!(
            "`tacive top` is not enabled in this build (recompile with `--features tui`)"
        ),
        Command::Cloud { action } => run_cloud(action).await,
        Command::Add(args) => run_add(args),
        Command::Connect(args) => run_connect(args).await,
        Command::Explain(args) => {
            let decision = run_explain(args).await?;
            if !decision.allowed {
                std::process::exit(2);
            }
            Ok(())
        }
        Command::Mcp { action } => run_mcp(action).await,
        Command::Check { config, json } => {
            let cfg = TaciveConfig::from_file(&config)?;
            let base_dir = config.parent();
            let state = cfg.build_state(base_dir, None).await?;
            let source_ids = state.sources.ids();
            let sidecars = state.sidecars.summaries();
            let capacity_groups = state.capacity.list_snapshots().await;
            let connectors = state.connectors.manifests();
            state.flush_logs().await;

            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "ok": true,
                        "config": config.display().to_string(),
                        "listen": cfg.listen,
                        "adminEnabled": state.admin_token.is_some(),
                        "mcpEnabled": cfg.mcp.enabled,
                        "connectors": connectors.len(),
                        "sources": source_ids,
                        "sidecars": sidecars,
                        "capacityGroups": capacity_groups.len(),
                    }))?
                );
            } else {
                let s = term::TermStyle::for_stdout();
                let sources_val = if source_ids.is_empty() {
                    format!("0  {}", s.dim("(none)"))
                } else {
                    format!("{}  {}", source_ids.len(), source_ids.join(", "))
                };
                println!();
                println!(
                    "  {} {}  {}",
                    s.ok(),
                    s.bold(&config.display().to_string()),
                    s.bold_green("valid")
                );
                println!();
                println!("{}", s.kv("Listen", &cfg.listen));
                println!(
                    "{}",
                    s.kv(
                        "MCP",
                        &if cfg.mcp.enabled {
                            s.status_on("enabled (/mcp)")
                        } else {
                            s.status_off("disabled")
                        }
                    )
                );
                println!(
                    "{}",
                    s.kv(
                        "Admin",
                        &if state.admin_token.is_some() {
                            s.status_on("enabled")
                        } else {
                            s.status_off("disabled")
                        }
                    )
                );
                println!("{}", s.kv("Connectors", &connectors.len().to_string()));
                println!("{}", s.kv("Sources", &sources_val));
                println!("{}", s.kv("Sidecars", &sidecars.len().to_string()));
                println!("{}", s.kv("Capacity", &capacity_groups.len().to_string()));
                println!();
            }
            Ok(())
        }
        Command::Keygen {
            mut credentials_key,
            mut kid,
            json,
        } => {
            if !credentials_key && !json && kid.is_none() && prompt::is_interactive_tty() {
                let opts = [
                    prompt::SelectOption {
                        value: "ed25519".to_owned(),
                        label: "Ed25519 token signing keypair".to_owned(),
                        badge: Some("tc_at_".to_owned()),
                        detail: Some("Sign per-caller scoped access tokens".to_owned()),
                    },
                    prompt::SelectOption {
                        value: "credentials_key".to_owned(),
                        label: "AES-256-GCM Vault master key".to_owned(),
                        badge: Some("vault".to_owned()),
                        detail: Some(
                            "Encrypt stored upstream secrets (TACIVE_CREDENTIALS_KEY)".to_owned(),
                        ),
                    },
                ];
                let picked =
                    prompt::with_prompter(|p| p.select("Key type", &opts, false, Some("ed25519")))?;
                if picked == 1 {
                    credentials_key = true;
                } else {
                    let chosen_kid =
                        prompt::with_prompter(|p| p.input("Key ID (kid)", Some("k1"), true, None))?;
                    kid = chosen_kid;
                }
            }
            let kid = kid.unwrap_or_else(|| "k1".to_owned());

            if credentials_key {
                let rng = SystemRandom::new();
                let mut seed = [0u8; 32];
                rng.fill(&mut seed)
                    .map_err(|_| anyhow::anyhow!("failed generating OS randomness"))?;
                let encoded = STANDARD.encode(seed);
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "kind": "aes-256-gcm",
                            "credentials_key": encoded,
                        }))?
                    );
                } else {
                    println!("TACIVE_CREDENTIALS_KEY={encoded}");
                }
                return Ok(());
            }

            let pair = generate_ed25519_pair()?;

            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "alg": "ed25519",
                        "kid": kid,
                        "public_key": pair.public_key,
                        "private_key": pair.private_key,
                    }))?
                );
            } else {
                let s = term::TermStyle::for_stdout();
                println!();
                println!(
                    "  {} {}  {}",
                    s.ok(),
                    s.bold("Ed25519 signing keypair"),
                    s.yellow("keep private_key secret")
                );
                println!();
                println!("{}", s.kv("Key ID", &s.bold(&kid)));
                println!("{}", s.kv("Public", &pair.public_key));
                println!("{}", s.kv("Private", &s.cyan(&pair.private_key)));
                println!();
                println!("  {}", s.dim("# Paste into your source config:"));
                println!("  [[sources.<id>.token_keys]]");
                println!("  kid = \"{kid}\"");
                println!("  alg = \"ed25519\"");
                println!("  public_key = \"{}\"", pair.public_key);
                println!();
            }
            Ok(())
        }
        Command::Token { action } => match action {
            TokenCommand::Mint {
                source,
                private_key,
                config,
                kid,
                mut subject,
                key_id,
                key_label,
                mut read_only,
                ttl_secs,
                principals,
                via,
                allow,
                json,
            } => {
                let guided_source = source.is_none();
                let (source, private_key, effective_ttl) = if let (Some(src), Some(pk)) =
                    (source.as_ref(), private_key.as_ref())
                {
                    (src.clone(), pk.clone(), ttl_secs.unwrap_or(3600))
                } else {
                    if !prompt::is_interactive_tty() {
                        anyhow::bail!(
                            "missing required `--source` / `--private-key` (run on a TTY for interactive mode or pass both flags)"
                        );
                    }
                    prompt::with_prompter(|p| {
                        let resolved_source = match source {
                            Some(s) => s,
                            None if config.is_file() => {
                                let cfg = TaciveConfig::from_file(&config)?;
                                let has_keyed =
                                    cfg.sources.values().any(|s| !s.token_keys.is_empty());
                                prompt::pick_source_from_config(&config, p, |_, src| {
                                    !has_keyed || !src.token_keys.is_empty()
                                })?
                            }
                            None => p
                                .input("Source ID", None, true, None)?
                                .ok_or_else(|| anyhow::anyhow!("missing source ID"))?,
                        };

                        let resolved_key = match private_key {
                            Some(k) => k,
                            None => p.secret("Ed25519 private key (from `tacive keygen`)", None)?,
                        };

                        let mut resolved_ttl = ttl_secs.unwrap_or(3600);
                        if guided_source {
                            read_only = p.confirm("Read-only token?", read_only)?;
                            if ttl_secs.is_none() {
                                let ttl_opts = [
                                    prompt::SelectOption {
                                        value: "900".to_owned(),
                                        label: "15 minutes".to_owned(),
                                        badge: None,
                                        detail: None,
                                    },
                                    prompt::SelectOption {
                                        value: "3600".to_owned(),
                                        label: "1 hour".to_owned(),
                                        badge: None,
                                        detail: None,
                                    },
                                    prompt::SelectOption {
                                        value: "86400".to_owned(),
                                        label: "24 hours".to_owned(),
                                        badge: None,
                                        detail: None,
                                    },
                                    prompt::SelectOption {
                                        value: "604800".to_owned(),
                                        label: "7 days".to_owned(),
                                        badge: None,
                                        detail: None,
                                    },
                                ];
                                let idx =
                                    p.select("Token lifetime", &ttl_opts, false, Some("3600"))?;
                                resolved_ttl = ttl_opts[idx].value.parse().unwrap_or(3600);
                            }
                            if subject.is_none() {
                                subject = p.input(
                                    "Caller subject (`sub`, e.g. agent:dev)",
                                    None,
                                    false,
                                    None,
                                )?;
                            }
                        }
                        Ok((resolved_source, resolved_key, resolved_ttl))
                    })?
                };

                let signing = decode_ed25519_seed(&private_key)?;
                let iat = now_ms() / 1000;
                let exp = iat.saturating_add(effective_ttl);
                let jti = format!("tok_{}", Uuid::new_v4().simple());
                let claims = AccessTokenClaims {
                    ses: None,
                    jti: jti.clone(),
                    src: source.clone(),
                    sub: subject,
                    key_id,
                    key_label,
                    ro: read_only,
                    pri: principals,
                    via,
                    allow,
                    iat,
                    exp,
                };
                let token = mint_access_token(ACCESS_TOKEN_PREFIX, &kid, &signing, &claims)?;
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "token": token,
                            "jti": jti,
                            "source": source,
                            "kid": kid,
                            "read_only": read_only,
                            "iat": iat,
                            "exp": exp,
                        }))?
                    );
                } else {
                    println!("{token}");
                }
                Ok(())
            }
        },
        Command::Connectors {
            dir,
            interactive,
            json,
        } => {
            let mut reg = ConnectorRegistry::with_official();
            if let Some(d) = dir {
                reg.load_dir(d)?;
            }
            let manifests = reg.manifests();
            if json {
                println!("{}", serde_json::to_string_pretty(&manifests)?);
            } else if interactive && prompt::is_interactive_tty() {
                let opts: Vec<prompt::SelectOption> = manifests
                    .iter()
                    .map(|m| prompt::SelectOption {
                        value: m.slug.clone(),
                        label: m.name.clone(),
                        badge: Some(m.handler.clone()),
                        detail: (!m.summary.is_empty()).then_some(m.summary.clone()),
                    })
                    .collect();
                let (selected_slug, should_add) = prompt::with_prompter(|p| {
                    let idx = p.select("Browse connectors", &opts, true, None)?;
                    let m = &manifests[idx];
                    let s = term::TermStyle::for_stderr();
                    p.info("")?;
                    p.info(&s.kv("Slug", &s.bold(&m.slug)))?;
                    p.info(&s.kv("Name", &m.name))?;
                    p.info(&s.kv("Handler", &m.handler))?;
                    p.info(&s.kv("Retries", &m.default_retry_max.to_string()))?;
                    if m.needs_login_uri {
                        p.info(&s.kv("OAuth", "Connect PKCE supported"))?;
                    }
                    if !m.fields.is_empty() {
                        let fnames: Vec<&str> = m.fields.iter().map(|f| f.name.as_str()).collect();
                        p.info(&s.kv("Fields", &fnames.join(", ")))?;
                    }
                    if !m.summary.is_empty() {
                        p.info(&s.kv("Summary", &m.summary))?;
                    }
                    p.info("")?;
                    let add_now =
                        p.confirm(&format!("Configure a `{}` source now?", m.slug), true)?;
                    Ok((m.slug.clone(), add_now))
                })?;
                if should_add {
                    run_add_preselected(AddArgs::default_for_cli(), Some(&selected_slug))?;
                }
            } else {
                let s = term::TermStyle::for_stdout();
                println!();
                println!(
                    "{}",
                    s.header(
                        "tacive connectors",
                        &s.dim(&format!("({} available)", manifests.len()))
                    )
                );
                println!();
                println!(
                    "  {}",
                    s.dim(&format!(
                        "{:<16} {:<10} {:<7} {}",
                        "SLUG", "HANDLER", "RETRIES", "NAME"
                    ))
                );
                println!("  {}", s.rule(64));
                for m in manifests {
                    println!(
                        "  {} {} {:<7} {}",
                        s.bold(&format!("{:<16}", m.slug)),
                        s.cyan(&format!("{:<10}", m.handler)),
                        m.default_retry_max,
                        m.name
                    );
                }
                println!();
            }
            Ok(())
        }
    }
}

fn decode_ed25519_seed(encoded: &str) -> anyhow::Result<SigningKey> {
    let trimmed = encoded.trim();
    let bytes = URL_SAFE_NO_PAD
        .decode(trimmed)
        .or_else(|_| URL_SAFE.decode(trimmed))
        .or_else(|_| STANDARD_NO_PAD.decode(trimmed))
        .or_else(|_| STANDARD.decode(trimmed))
        .map_err(|e| anyhow::anyhow!("invalid base64 private key: {e}"))?;
    let seed: [u8; 32] = bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("Ed25519 private key must decode to 32 bytes"))?;
    Ok(SigningKey::from_bytes(&seed))
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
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
    let s = term::TermStyle::for_stderr();
    eprintln!("\n  {} {}", s.dim("○"), s.dim("tacive stopped cleanly"));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_long_help_includes_agent_setup_and_docs() {
        let mut root = Cli::command();
        let root_help = root.render_long_help().to_string();
        assert!(root_help.contains("Non-Interactive / Agent Setup:"));
        assert!(root_help.contains("tacive init --yes"));
        assert!(root_help.contains("tacive connectors --json"));
        assert!(root_help.contains("https://github.com/tacive/tacive/blob/main/docs/agents.md"));

        let add_cmd = root
            .find_subcommand_mut("add")
            .expect("add subcommand exists");
        let add_help = add_cmd.render_long_help().to_string();
        assert!(add_help.contains("tacive connectors --json"));
        assert!(add_help.contains("tacive check --json"));

        let mcp_cmd = root
            .find_subcommand_mut("mcp")
            .expect("mcp subcommand exists");
        let mcp_serve = mcp_cmd
            .find_subcommand_mut("serve")
            .expect("mcp serve subcommand exists");
        let mcp_serve_help = mcp_serve.render_long_help().to_string();
        assert!(mcp_serve_help.contains("mcpServers"));
        assert!(mcp_serve_help.contains("--standalone"));
    }

    #[test]
    fn cloud_tunnel_subcommand_parses_and_top_level_tunnel_is_rejected() {
        assert!(Cli::try_parse_from(["tacive", "tunnel"]).is_err());

        #[cfg(feature = "cloud")]
        {
            let cli = Cli::try_parse_from([
                "tacive",
                "cloud",
                "tunnel",
                "--token",
                "ttn_live_test",
                "--read-only",
            ])
            .expect("tacive cloud tunnel should parse");
            match cli.command {
                Some(Command::Cloud {
                    action: CloudCommand::Tunnel(args),
                }) => {
                    assert_eq!(args.token.as_deref(), Some("ttn_live_test"));
                    assert!(args.read_only);
                }
                _ => panic!("expected Command::Cloud(CloudCommand::Tunnel)"),
            }
        }
    }

    #[test]
    fn new_cloud_ops_and_completions_commands_parse() {
        assert!(Cli::try_parse_from(["tacive", "cloud", "login", "--token", "tca_123"]).is_ok());
        assert!(Cli::try_parse_from(["tacive", "cloud", "sources", "list", "--json"]).is_ok());
        assert!(Cli::try_parse_from(["tacive", "cloud", "sessions", "revoke", "ses_abc"]).is_ok());
        assert!(
            Cli::try_parse_from(["tacive", "cloud", "tunnels", "mint-token", "prod-vpc"]).is_ok()
        );
        assert!(Cli::try_parse_from(["tacive", "cloud", "budgets", "list"]).is_ok());
        assert!(Cli::try_parse_from(["tacive", "cloud", "api", "get", "/sources"]).is_ok());
        assert!(Cli::try_parse_from(["tacive", "status", "--json"]).is_ok());
        assert!(
            Cli::try_parse_from(["tacive", "logs", "--status", "4xx", "--limit", "20"]).is_ok()
        );
        assert!(Cli::try_parse_from(["tacive", "completions", "zsh"]).is_ok());
    }
}
