//! `tacive init`: one-command project bootstrap and `.env` autoloader.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::Context;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use clap::Args;
use ring::rand::{SecureRandom, SystemRandom};
use tacive_core::TaciveConfig;

use crate::term::TermStyle;

const INIT_AFTER_LONG_HELP: &str = "\
Examples:
  tacive init --yes                  Non-interactive setup with starter echo playground source
  tacive init --yes --no-playground  Non-interactive setup with an empty sources map

Note for agents:
  Never read or print the generated `.env` file. Reference secrets in `tacive.toml`
  via `*_env` fields and run `tacive agents --write` to sync workspace instructions.";

#[derive(Args, Debug, Clone)]
#[command(after_long_help = INIT_AFTER_LONG_HELP)]
pub struct InitArgs {
    /// Target directory to initialize (defaults to the current directory).
    #[arg(short, long, default_value = ".")]
    pub dir: PathBuf,

    /// Listen address to write into tacive.toml and TACIVE_URL.
    #[arg(short, long, default_value = "127.0.0.1:8080")]
    pub listen: String,

    /// Skip generating the starter `echo` playground source in tacive.toml.
    #[arg(long)]
    pub no_playground: bool,

    /// Overwrite existing tacive.toml and .env files if present.
    #[arg(short, long)]
    pub force: bool,

    /// Accept defaults without interactive prompts.
    #[arg(short = 'y', long)]
    pub yes: bool,
}

#[cfg(feature = "tui")]
impl InitArgs {
    pub fn default_for_cli() -> Self {
        Self {
            dir: PathBuf::from("."),
            listen: "127.0.0.1:8080".to_owned(),
            no_playground: false,
            force: false,
            yes: false,
        }
    }
}

pub fn run_init(mut args: InitArgs) -> anyhow::Result<()> {
    let interactive_init = crate::prompt::is_interactive_tty() && !args.yes;
    if interactive_init && args.listen == "127.0.0.1:8080" && !args.no_playground {
        let s = TermStyle::for_stderr();
        eprintln!();
        eprintln!("{}", s.header("tacive init", &s.dim("workspace setup")));
        eprintln!();
        let (listen, include_playground) = crate::prompt::with_prompter(|p| {
            let listen = p
                .input("Listen address", Some(&args.listen), true, None)?
                .unwrap_or_else(|| args.listen.clone());
            let pg = p.confirm("Include starter `echo` playground source?", true)?;
            Ok((listen, pg))
        })?;
        args.listen = listen;
        args.no_playground = !include_playground;
    }

    let summary = run_init_in_dir(&args)?;
    let s = TermStyle::for_stdout();

    println!();
    println!(
        "{}",
        s.header("tacive init", &s.status_on("workspace ready"))
    );
    println!();
    println!("{}", s.kv("Directory", &summary.dir.display().to_string()));
    println!(
        "{}",
        s.kv(
            "Env file",
            &format!("{} {}", summary.env_path.display(), s.dim("(mode 0600)"))
        )
    );
    println!(
        "{}",
        s.kv("Config", &summary.config_path.display().to_string())
    );
    if summary.gitignore_updated {
        println!(
            "{}",
            s.kv(
                "Gitignore",
                &format!(
                    "{} {}",
                    summary.gitignore_path.display(),
                    s.dim("(.env, .tacive-vault.json, .tacive-logs/)")
                )
            )
        );
    }

    println!();
    println!("  {}", s.bold("Secrets (.env)"));
    println!(
        "{}",
        s.kv(
            "Admin",
            &format!("TACIVE_ADMIN_TOKEN={}...", summary.admin_token_prefix)
        )
    );
    println!(
        "{}",
        s.kv(
            "MCP",
            &format!("TACIVE_MCP_TOKEN={}...", summary.mcp_token_prefix)
        )
    );
    println!(
        "{}",
        s.kv("Vault", "TACIVE_CREDENTIALS_KEY (32-byte AES-256-GCM)")
    );
    println!(
        "{}",
        s.kv(
            "URL",
            &format!("TACIVE_URL={}", s.underline_cyan(&summary.tacive_url))
        )
    );

    println!();
    println!("  {}", s.bold("Next steps"));
    if args.dir != Path::new(".") {
        println!(
            "    {} cd {}",
            s.arrow(),
            s.cyan(&args.dir.display().to_string())
        );
    }
    println!(
        "    {} {}      {}",
        s.arrow(),
        s.cyan("tacive serve"),
        s.dim(&format!("HTTP gateway + /mcp on {}", args.listen))
    );
    println!(
        "    {} {}  {}",
        s.arrow(),
        s.cyan("tacive mcp serve"),
        s.dim("stdio MCP for your agent")
    );
    println!(
        "    {} {}    {}",
        s.arrow(),
        s.cyan("tacive agents"),
        s.dim("generate AGENTS.md / CLAUDE.md instructions")
    );
    println!(
        "    {} {}        {}",
        s.arrow(),
        s.cyan("tacive top"),
        s.dim("live telemetry monitor")
    );
    if !args.no_playground {
        println!(
            "    {} {} {}",
            s.arrow(),
            s.cyan(&format!("curl -s http://{}/echo/get", args.listen)),
            s.dim("| head")
        );
    }
    println!();

    if interactive_init {
        let add_source_now = crate::prompt::with_prompter(|p| {
            p.confirm("Add a source now (Stripe, Postgres, OpenAI, ...)?", false)
        })?;
        if add_source_now {
            crate::wizard::run_add(crate::wizard::AddArgs {
                config: summary.config_path,
                connectors_dir: summary.dir.join("connectors"),
                print_only: false,
            })?;
        }
    }

    Ok(())
}

#[derive(Debug)]
struct InitSummary {
    dir: PathBuf,
    env_path: PathBuf,
    config_path: PathBuf,
    gitignore_path: PathBuf,
    gitignore_updated: bool,
    admin_token_prefix: String,
    mcp_token_prefix: String,
    tacive_url: String,
}

fn run_init_in_dir(args: &InitArgs) -> anyhow::Result<InitSummary> {
    fs::create_dir_all(&args.dir)
        .with_context(|| format!("failed to create directory {}", args.dir.display()))?;

    let env_path = args.dir.join(".env");
    let config_path = args.dir.join("tacive.toml");

    if !args.force {
        if config_path.exists() {
            anyhow::bail!(
                "{} already exists (pass --force to overwrite)",
                config_path.display()
            );
        }
        if env_path.exists() {
            anyhow::bail!(
                "{} already exists (pass --force to overwrite)",
                env_path.display()
            );
        }
    }

    let (admin_token, mcp_token, credentials_key) = generate_secrets()?;
    let tacive_url = format!("http://{}", args.listen);
    let env_body = format!(
        "# Generated by `tacive init`. Keep out of version control.\n\
         TACIVE_ADMIN_TOKEN={admin_token}\n\
         TACIVE_MCP_TOKEN={mcp_token}\n\
         TACIVE_CREDENTIALS_KEY={credentials_key}\n\
         TACIVE_URL={tacive_url}\n"
    );

    write_private_file(&env_path, env_body.as_bytes())?;

    let config_body = render_starter_config(&args.listen, !args.no_playground);
    TaciveConfig::from_toml_str(&config_body)
        .context("generated starter tacive.toml failed validation")?;
    write_private_file(&config_path, config_body.as_bytes())?;

    let gitignore_path = args.dir.join(".gitignore");
    let gitignore_updated = ensure_gitignore_entries(&gitignore_path)?;

    let admin_token_prefix = admin_token.chars().take(12).collect();
    let mcp_token_prefix = mcp_token.chars().take(12).collect();
    Ok(InitSummary {
        dir: args.dir.clone(),
        env_path,
        config_path,
        gitignore_path,
        gitignore_updated,
        admin_token_prefix,
        mcp_token_prefix,
        tacive_url,
    })
}

fn generate_secrets() -> anyhow::Result<(String, String, String)> {
    let rng = SystemRandom::new();

    let mut token_bytes = [0u8; 32];
    rng.fill(&mut token_bytes)
        .map_err(|_| anyhow::anyhow!("CSPRNG failed while generating TACIVE_ADMIN_TOKEN"))?;
    let admin_token = format!("tc_adm_{}", URL_SAFE_NO_PAD.encode(token_bytes));

    let mut mcp_bytes = [0u8; 32];
    rng.fill(&mut mcp_bytes)
        .map_err(|_| anyhow::anyhow!("CSPRNG failed while generating TACIVE_MCP_TOKEN"))?;
    let mcp_token = format!("tc_mcp_{}", URL_SAFE_NO_PAD.encode(mcp_bytes));

    let mut key_bytes = [0u8; 32];
    rng.fill(&mut key_bytes)
        .map_err(|_| anyhow::anyhow!("CSPRNG failed while generating TACIVE_CREDENTIALS_KEY"))?;
    let credentials_key = STANDARD.encode(key_bytes);

    Ok((admin_token, mcp_token, credentials_key))
}

pub(crate) fn write_private_file(path: &Path, contents: &[u8]) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

        let mut file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .with_context(|| format!("failed to open {}", path.display()))?;
        file.write_all(contents)
            .with_context(|| format!("failed to write {}", path.display()))?;
        // Ensure mode is 0600 even if overwriting an existing file via --force.
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .with_context(|| format!("failed to chmod 0600 {}", path.display()))?;
        Ok(())
    }

    #[cfg(not(unix))]
    {
        let mut file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(path)
            .with_context(|| format!("failed to open {}", path.display()))?;
        file.write_all(contents)
            .with_context(|| format!("failed to write {}", path.display()))?;
        Ok(())
    }
}

fn render_starter_config(listen: &str, include_playground: bool) -> String {
    let mut out = format!(
        "# tacive configuration (generated by `tacive init`)\n\
         listen = \"{listen}\"\n\
         connectors_dir = \"./connectors\"\n\
         admin_token_env = \"TACIVE_ADMIN_TOKEN\"\n\
         credentials_key_env = \"TACIVE_CREDENTIALS_KEY\"\n\
         vault_path = \"./.tacive-vault.json\"\n\
         \n\
         [resolver]\n\
         mode = \"path\"\n\
         \n\
         [logs]\n\
         file_path = \"./.tacive-logs/access.jsonl\"\n\
         stdout = true\n\
         max_file_bytes = 10485760\n\
         max_files = 5\n\
         \n\
         [mcp]\n\
         token_env = \"TACIVE_MCP_TOKEN\"\n\
         allow_admin_token = true\n"
    );

    if include_playground {
        out.push_str(&format!(
            "\n\
             # Starter unauthenticated HTTP source (try `curl http://{listen}/echo/get`).\n\
             # Run `tacive add` to configure authenticated APIs, Postgres, MySQL, or MCP sources.\n\
             [sources.echo]\n\
             handler = \"http\"\n\
             origin = \"https://echo.tacive.cloud\"\n\
             allow_anonymous = true\n\
             \n\
             [sources.echo.limits]\n\
             max_concurrent = 10\n\
             max_queue_depth = 50\n\
             queue_timeout_ms = 5000\n\
             \n\
             [sources.echo.cache]\n\
             enabled = true\n\
             max_ttl_secs = 60\n\
             \n\
             [sources.echo.policy]\n\
             allow = [\"GET /get\", \"GET /status/*\", \"GET /cache/*\", \"GET /throttle\"]\n\
             deny = [\"DELETE /**\"]\n"
        ));
    }

    out
}

fn ensure_gitignore_entries(path: &Path) -> anyhow::Result<bool> {
    const REQUIRED: &[&str] = &[".env", ".tacive-vault.json", ".tacive-logs/"];

    let existing = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(err) => return Err(err).with_context(|| format!("failed to read {}", path.display())),
    };

    let present: Vec<&str> = existing
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect();

    let missing: Vec<&str> = REQUIRED
        .iter()
        .copied()
        .filter(|entry| !present.contains(entry))
        .collect();

    if missing.is_empty() {
        return Ok(false);
    }

    let mut updated = existing;
    if !updated.is_empty() && !updated.ends_with('\n') {
        updated.push('\n');
    }
    for entry in missing {
        updated.push_str(entry);
        updated.push('\n');
    }

    fs::write(path, updated.as_bytes())
        .with_context(|| format!("failed to write {}", path.display()))?;
    Ok(true)
}

/// Load key=value pairs from `.env` in `dir` before Tokio starts without
/// overriding variables already present in the process environment.
///
/// # Safety contract
/// Must be called once at process startup before spawning worker threads
/// (for example, before building the Tokio multi-threaded runtime).
pub fn load_dotenv_if_present(dir: &Path) {
    let candidate = dir.join(".env");
    let Ok(raw) = fs::read_to_string(&candidate) else {
        return;
    };

    for (key, value) in parse_dotenv_lines(&raw) {
        if std::env::var_os(&key).is_none() {
            // SAFETY: invoked synchronously in `main()` before creating the
            // Tokio runtime or spawning any background threads.
            unsafe {
                std::env::set_var(key, value);
            }
        }
    }
}

fn parse_dotenv_lines(raw: &str) -> Vec<(String, String)> {
    let mut pairs = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let without_export = trimmed.strip_prefix("export ").unwrap_or(trimmed).trim();
        let Some((raw_key, raw_val)) = without_export.split_once('=') else {
            continue;
        };
        let key = raw_key.trim();
        if key.is_empty()
            || key.contains(char::is_whitespace)
            || key.contains('\0')
            || key.contains('=')
        {
            continue;
        }
        let val = unquote_dotenv_value(raw_val.trim());
        if val.contains('\0') {
            continue;
        }
        pairs.push((key.to_owned(), val));
    }
    pairs
}

fn unquote_dotenv_value(raw: &str) -> String {
    if raw.len() >= 2
        && ((raw.starts_with('"') && raw.ends_with('"'))
            || (raw.starts_with('\'') && raw.ends_with('\'')))
    {
        return raw[1..raw.len() - 1].to_owned();
    }
    raw.to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tacive_core::SecretSealer;

    fn temp_workspace(label: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("tacive-init-test-{label}-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).expect("create temp workspace");
        dir
    }

    #[test]
    fn init_generates_valid_config_0600_env_and_respects_force() {
        let dir = temp_workspace("basic");
        let args = InitArgs {
            dir: dir.clone(),
            listen: "127.0.0.1:9090".to_owned(),
            no_playground: false,
            force: false,
            yes: false,
        };

        let summary = run_init_in_dir(&args).expect("first init succeeds");
        assert!(summary.env_path.is_file());
        assert!(summary.config_path.is_file());
        assert!(summary.gitignore_updated);

        let mut cfg = TaciveConfig::from_file(&summary.config_path).expect("valid generated toml");
        assert_eq!(cfg.listen, "127.0.0.1:9090");
        assert_eq!(cfg.mcp.token_env.as_deref(), Some("TACIVE_MCP_TOKEN"));
        assert!(cfg.mcp.allow_admin_token);
        assert!(cfg.sources.contains_key("echo"));
        let echo = cfg.sources.get("echo").expect("echo source");
        assert_eq!(echo.origin.as_deref(), Some("https://echo.tacive.cloud"));
        assert!(echo.allow_anonymous);

        let env_raw = fs::read_to_string(&summary.env_path).expect("read .env");
        let parsed = parse_dotenv_lines(&env_raw);
        let token = parsed
            .iter()
            .find(|(k, _)| k == "TACIVE_ADMIN_TOKEN")
            .expect("TACIVE_ADMIN_TOKEN present")
            .1
            .clone();
        assert!(token.starts_with("tc_adm_"));
        let mcp_token = parsed
            .iter()
            .find(|(k, _)| k == "TACIVE_MCP_TOKEN")
            .expect("TACIVE_MCP_TOKEN present")
            .1
            .clone();
        assert!(mcp_token.starts_with("tc_mcp_"));
        let key = parsed
            .iter()
            .find(|(k, _)| k == "TACIVE_CREDENTIALS_KEY")
            .expect("TACIVE_CREDENTIALS_KEY present")
            .1
            .clone();
        SecretSealer::from_base64(&key).expect("generated key decodes as 32-byte AES key");

        // Verify the generated config passes full runtime handler/policy/vault construction.
        cfg.admin_token_env = None;
        cfg.admin_token = Some(token);
        cfg.credentials_key_env = None;
        cfg.credentials_key = Some(key);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build current-thread runtime");
        let state = rt
            .block_on(cfg.build_state(Some(&dir), None))
            .expect("generated config builds full AppState cleanly");
        assert_eq!(state.sources.ids(), vec!["echo".to_owned()]);

        let url = parsed
            .iter()
            .find(|(k, _)| k == "TACIVE_URL")
            .expect("TACIVE_URL present")
            .1
            .clone();
        assert_eq!(url, "http://127.0.0.1:9090");

        let gitignore = fs::read_to_string(&summary.gitignore_path).expect("read .gitignore");
        assert!(gitignore.lines().any(|l| l.trim() == ".env"));
        assert!(gitignore.lines().any(|l| l.trim() == ".tacive-vault.json"));
        assert!(gitignore.lines().any(|l| l.trim() == ".tacive-logs/"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&summary.env_path)
                .expect("stat .env")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Re-running without --force must refuse to overwrite.
        let err = run_init_in_dir(&args).expect_err("re-init without --force fails");
        assert!(err.to_string().contains("--force"));

        // Re-running with --force and --no-playground succeeds cleanly and omits httpbin.
        let force_args = InitArgs {
            no_playground: true,
            force: true,
            ..args
        };
        let forced = run_init_in_dir(&force_args).expect("re-init with --force succeeds");
        assert!(!forced.gitignore_updated);
        let cfg_forced = TaciveConfig::from_file(&forced.config_path).expect("valid forced toml");
        assert!(cfg_forced.sources.is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_dotenv_lines_handles_quotes_and_comments() {
        let raw = r#"
            # comment line
            TACIVE_ADMIN_TOKEN=tc_adm_abc123
            export TACIVE_CREDENTIALS_KEY="base64+key=="
            TACIVE_URL='http://127.0.0.1:8080'

            INVALID_NO_EQUALS
        "#;
        let parsed = parse_dotenv_lines(raw);
        assert_eq!(
            parsed,
            vec![
                ("TACIVE_ADMIN_TOKEN".to_owned(), "tc_adm_abc123".to_owned()),
                (
                    "TACIVE_CREDENTIALS_KEY".to_owned(),
                    "base64+key==".to_owned()
                ),
                ("TACIVE_URL".to_owned(), "http://127.0.0.1:8080".to_owned()),
            ]
        );
    }
}
