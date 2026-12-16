//! `tacive agents`: generate, sync, and verify workspace agent instruction files
//! (`AGENTS.md`, `CLAUDE.md`, `.github/copilot-instructions.md`) tailored to
//! the workspace's `tacive.toml` without exposing any secrets.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Component, Path, PathBuf};

use anyhow::{Context as _, bail};
use clap::{Args, ValueEnum};
use tacive_core::{ResolverMode, TaciveConfig};

use crate::term::TermStyle;

pub const BEGIN_MARKER: &str = "<!-- tacive:begin -->";
pub const END_MARKER: &str = "<!-- tacive:end -->";

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentTarget {
    /// Standard `AGENTS.md` (Antigravity, Codex, Cursor, OpenCode, etc.)
    Agents,
    /// Claude Code `CLAUDE.md`
    Claude,
    /// GitHub Copilot `.github/copilot-instructions.md`
    Copilot,
    /// Sync `AGENTS.md`, `CLAUDE.md`, and `.github/copilot-instructions.md`
    All,
}

impl AgentTarget {
    fn relative_paths(self) -> &'static [&'static str] {
        match self {
            Self::Agents => &["AGENTS.md"],
            Self::Claude => &["CLAUDE.md"],
            Self::Copilot => &[".github/copilot-instructions.md"],
            Self::All => &["AGENTS.md", "CLAUDE.md", ".github/copilot-instructions.md"],
        }
    }
}

const AGENTS_AFTER_LONG_HELP: &str = "\
Examples:
  tacive agents --print          Print the managed Markdown block to stdout
  tacive agents --write          Create or update the managed block in AGENTS.md
  tacive agents --target all     Sync AGENTS.md, CLAUDE.md, and .github/copilot-instructions.md
  tacive agents --out CLAUDE.md  Write or update a specific instruction file
  tacive agents --check          Exit non-zero if target instruction file(s) are missing or drifted";

#[derive(Args, Debug, Clone)]
#[command(after_long_help = AGENTS_AFTER_LONG_HELP)]
pub struct AgentsArgs {
    /// Path to the tacive TOML configuration file.
    #[arg(short, long, default_value = "tacive.toml")]
    pub config: PathBuf,

    /// Target workspace directory for standard agent instruction files.
    #[arg(short, long)]
    pub dir: Option<PathBuf>,

    /// Standard instruction file target(s) to write or check (repeatable).
    #[arg(short, long = "target", value_enum)]
    pub targets: Vec<AgentTarget>,

    /// Custom output file path to write or check.
    #[arg(short, long)]
    pub out: Option<PathBuf>,

    /// Write or update the managed `tacive` block in target file(s) in place.
    #[arg(short, long, conflicts_with_all = ["print", "check"])]
    pub write: bool,

    /// Print the rendered Markdown block to stdout without modifying files.
    #[arg(long, conflicts_with_all = ["write", "check"])]
    pub print: bool,

    /// Verify that target instruction file(s) exist and match the current config.
    #[arg(long, conflicts_with_all = ["write", "print"])]
    pub check: bool,
}

#[cfg(feature = "tui")]
impl AgentsArgs {
    pub fn default_for_cli() -> Self {
        Self {
            config: PathBuf::from("tacive.toml"),
            dir: None,
            targets: Vec::new(),
            out: None,
            write: false,
            print: false,
            check: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncStatus {
    Created,
    Updated,
    Unchanged,
}

pub fn run_agents(args: AgentsArgs) -> anyhow::Result<()> {
    let cfg = load_optional_config(&args.config)?;
    let block = render_agent_instructions(cfg.as_ref());

    if args.print {
        println!("{block}");
        return Ok(());
    }

    let base_dir = args
        .dir
        .clone()
        .unwrap_or_else(|| default_base_dir(&args.config));

    if args.check {
        let paths = resolve_target_paths(&base_dir, &args.targets, args.out.as_deref());
        return run_check(&paths, &block);
    }

    if args.write || !args.targets.is_empty() || args.out.is_some() {
        let paths = resolve_target_paths(&base_dir, &args.targets, args.out.as_deref());
        return run_write(&paths, &block);
    }

    #[cfg(feature = "tui")]
    if crate::prompt::is_interactive_tty() {
        return run_interactive(&base_dir, cfg.is_some(), &block);
    }

    println!("{block}");
    Ok(())
}

#[cfg(feature = "tui")]
fn run_interactive(base_dir: &Path, has_config: bool, block: &str) -> anyhow::Result<()> {
    use crate::prompt::{SelectOption, with_prompter};

    let s = TermStyle::for_stderr();
    let badge = if has_config {
        s.status_on("tacive.toml loaded")
    } else {
        s.dim("generic template")
    };
    eprintln!();
    eprintln!("{}", s.header("tacive agents", &badge));
    eprintln!();

    let candidates = [
        ("AGENTS.md", "Standard agent instructions", "default"),
        ("CLAUDE.md", "Claude Code instructions", "claude"),
        (
            ".github/copilot-instructions.md",
            "GitHub Copilot instructions",
            "copilot",
        ),
    ];

    let options: Vec<SelectOption> = candidates
        .iter()
        .map(|(rel, desc, badge)| SelectOption {
            value: (*rel).to_owned(),
            label: (*rel).to_owned(),
            badge: Some((*badge).to_owned()),
            detail: Some((*desc).to_owned()),
        })
        .collect();

    let initial_checked = vec![
        true,
        base_dir.join("CLAUDE.md").exists(),
        base_dir.join(".github/copilot-instructions.md").exists(),
    ];

    let picked = with_prompter(|p| {
        p.multi_select(
            "Select instruction files to create or update",
            &options,
            false,
            &initial_checked,
        )
    })?;

    if picked.is_empty() {
        eprintln!(
            "  {} {}",
            s.dim("·"),
            s.dim("no files selected — run `tacive agents --print` to preview")
        );
        eprintln!();
        return Ok(());
    }

    let paths: Vec<PathBuf> = picked
        .into_iter()
        .map(|idx| base_dir.join(candidates[idx].0))
        .collect();
    run_write(&paths, block)
}

fn run_write(paths: &[PathBuf], block: &str) -> anyhow::Result<()> {
    let s = TermStyle::for_stdout();
    println!();
    println!("{}", s.header("tacive agents", &s.status_on("synced")));
    println!();
    for path in paths {
        let status = sync_file(path, block)?;
        let label = match status {
            SyncStatus::Created => format!("{} {}", s.ok(), s.green("created")),
            SyncStatus::Updated => format!("{} {}", s.ok(), s.cyan("updated")),
            SyncStatus::Unchanged => format!("{} {}", s.dim("·"), s.dim("unchanged")),
        };
        println!("  {label:<24} {}", path.display());
    }
    println!();
    Ok(())
}

fn run_check(paths: &[PathBuf], block: &str) -> anyhow::Result<()> {
    let s = TermStyle::for_stdout();
    println!();
    println!("{}", s.header("tacive agents", &s.dim("check")));
    println!();

    let mut issues = Vec::new();
    for path in paths {
        if !path.exists() {
            println!(
                "  {} {:<12} {}",
                s.err(),
                s.bold_red("missing"),
                path.display()
            );
            issues.push(format!("{} (missing)", path.display()));
            continue;
        }
        let existing = fs::read_to_string(path)
            .with_context(|| format!("failed to read {}", path.display()))?;
        match merge_managed_block(Some(&existing), block) {
            Ok((_, SyncStatus::Unchanged)) => {
                println!(
                    "  {} {:<12} {}",
                    s.ok(),
                    s.green("up to date"),
                    path.display()
                );
            }
            Ok((_, SyncStatus::Created | SyncStatus::Updated)) => {
                println!(
                    "  {} {:<12} {}",
                    s.err(),
                    s.yellow("out of date"),
                    path.display()
                );
                issues.push(format!("{} (out of date)", path.display()));
            }
            Err(err) => {
                println!(
                    "  {} {:<12} {} ({err})",
                    s.err(),
                    s.bold_red("invalid"),
                    path.display()
                );
                issues.push(format!("{} ({err})", path.display()));
            }
        }
    }
    println!();

    if !issues.is_empty() {
        bail!(
            "{} agent instruction file(s) need attention ({}) — run `tacive agents --write` to sync",
            issues.len(),
            issues.join(", ")
        );
    }
    Ok(())
}

pub fn load_optional_config(path: &Path) -> anyhow::Result<Option<TaciveConfig>> {
    if path.exists() {
        return TaciveConfig::from_file(path).map(Some);
    }
    if path == Path::new("tacive.toml") {
        return Ok(None);
    }
    bail!("{} not found", path.display())
}

fn default_base_dir(config: &Path) -> PathBuf {
    match config.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

pub fn resolve_target_paths(
    base_dir: &Path,
    targets: &[AgentTarget],
    out: Option<&Path>,
) -> Vec<PathBuf> {
    let mut raw = Vec::new();
    for target in targets {
        for rel in target.relative_paths() {
            raw.push(base_dir.join(rel));
        }
    }
    if let Some(custom) = out {
        raw.push(custom.to_path_buf());
    }
    if raw.is_empty() {
        raw.push(base_dir.join("AGENTS.md"));
    }

    let mut seen = BTreeSet::new();
    let mut deduped = Vec::with_capacity(raw.len());
    for path in raw {
        let key = lexical_normalize(&path);
        if seen.insert(key) {
            deduped.push(path);
        }
    }
    deduped
}

fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push(comp);
                }
            }
            other => out.push(other),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        out
    }
}

pub fn sync_file(path: &Path, block: &str) -> anyhow::Result<SyncStatus> {
    let existing = if path.exists() {
        Some(
            fs::read_to_string(path)
                .with_context(|| format!("failed to read {}", path.display()))?,
        )
    } else {
        None
    };

    let (merged, status) = merge_managed_block(existing.as_deref(), block)?;
    if status != SyncStatus::Unchanged {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .with_context(|| format!("failed to create directory {}", parent.display()))?;
        }
        fs::write(path, merged).with_context(|| format!("failed to write {}", path.display()))?;
    }
    Ok(status)
}

pub fn merge_managed_block(
    existing: Option<&str>,
    block: &str,
) -> anyhow::Result<(String, SyncStatus)> {
    let Some(raw) = existing else {
        return Ok((
            format!("# Agent Instructions\n\n{block}\n"),
            SyncStatus::Created,
        ));
    };

    let mut begin_spans = Vec::new();
    let mut end_spans = Vec::new();
    let mut offset = 0usize;
    for chunk in raw.split_inclusive('\n') {
        let line_no_nl = chunk
            .strip_suffix('\n')
            .unwrap_or(chunk)
            .strip_suffix('\r')
            .unwrap_or_else(|| chunk.strip_suffix('\n').unwrap_or(chunk));
        let trimmed = line_no_nl.trim();
        let line_end = offset + line_no_nl.len();
        if trimmed == BEGIN_MARKER {
            begin_spans.push((offset, line_end));
        } else if trimmed == END_MARKER {
            end_spans.push((offset, line_end));
        }
        offset += chunk.len();
    }

    if begin_spans.len() > 1 {
        bail!("found multiple `{BEGIN_MARKER}` markers");
    }
    if end_spans.len() > 1 {
        bail!("found multiple `{END_MARKER}` markers");
    }

    match (begin_spans.first().copied(), end_spans.first().copied()) {
        (Some(_), None) => bail!("found `{BEGIN_MARKER}` without matching `{END_MARKER}`"),
        (None, Some(_)) => bail!("found `{END_MARKER}` without matching `{BEGIN_MARKER}`"),
        (Some((b_start, _)), Some((e_start, _))) if e_start < b_start => {
            bail!("found `{END_MARKER}` before `{BEGIN_MARKER}`")
        }
        (Some((b_start, _)), Some((_, e_end))) => {
            let mut out = String::with_capacity(raw.len() + block.len());
            out.push_str(&raw[..b_start]);
            out.push_str(block);
            out.push_str(&raw[e_end..]);
            if out == raw {
                Ok((out, SyncStatus::Unchanged))
            } else {
                Ok((out, SyncStatus::Updated))
            }
        }
        (None, None) => {
            if raw.trim().is_empty() {
                return Ok((
                    format!("# Agent Instructions\n\n{block}\n"),
                    SyncStatus::Created,
                ));
            }
            let mut out = String::with_capacity(raw.len() + block.len() + 4);
            out.push_str(raw);
            if raw.ends_with("\n\n") || raw.ends_with("\r\n\r\n") {
                // Already ends on a blank line boundary.
            } else if raw.ends_with('\n') {
                out.push('\n');
            } else {
                out.push_str("\n\n");
            }
            out.push_str(block);
            out.push('\n');
            Ok((out, SyncStatus::Updated))
        }
    }
}

/// Render a secret-safe managed Markdown block describing how coding/AI agents
/// should interact with `tacive` in this workspace.
pub fn render_agent_instructions(cfg: Option<&TaciveConfig>) -> String {
    let mut out = String::new();
    out.push_str(BEGIN_MARKER);
    out.push('\n');
    out.push_str("## Using `tacive`\n\n");
    out.push_str(
        "`tacive` is the governed source runtime and MCP gateway for this workspace: route all configured API, database, and upstream MCP calls through `tacive` instead of connecting directly.\n\n",
    );

    let secret_files = collect_secret_file_list(cfg);
    out.push_str("### Security & Credential Rules\n\n");
    out.push_str(
        "- **Never bypass `tacive`:** Call configured APIs, databases, and upstream MCP tools via `tacive`'s MCP server or HTTP gateway.\n",
    );
    out.push_str(&format!(
        "- **Never read, print, or commit secret/state files:** {}; keep them out of prompts and version control.\n",
        secret_files
            .iter()
            .map(|p| format!("`{p}`"))
            .collect::<Vec<_>>()
            .join(", ")
    ));
    out.push_str(
        "- **Never ask for raw upstream secrets:** Upstream tokens, API keys, and DB passwords stay sealed in `tacive`. If a source needs setup or OAuth consent, direct the operator to `tacive add` or `tacive connect <source>`.\n",
    );
    out.push_str(
        "- **Respect `403` (`policy_denied`) boundaries:** A `403` response is an intentional Mini-IAM guardrail—do not retry, probe, or attempt workarounds (inspect permissions with `get_source_policy` or `tacive explain`).\n\n",
    );

    out.push_str("### MCP Tool Workflow\n\n");
    out.push_str(
        "Connect via stdio (`tacive mcp serve`) or Streamable HTTP (`POST /mcp` when enabled):\n\n",
    );
    out.push_str(
        "1. Call `list_sources` first to discover accessible source IDs, handler kinds, and live concurrency limits.\n",
    );
    out.push_str("2. Check `get_source_policy` before planning writes or destructive calls.\n");
    out.push_str(
        "3. **HTTP sources:** Use `source_read_request` for `GET`/`HEAD` reads and `source_request` for `POST`/`PUT`/`PATCH`/`DELETE` writes.\n",
    );
    out.push_str(
        "4. **SQL sources (`postgres`, `mysql`, SQL sidecars):** Inspect tables with `source_schema`, check row counts with `source_count_rows`, and run `source_query` with bound `params` (never interpolate values into SQL).\n",
    );
    out.push_str(
        "5. **Upstream MCP sources:** Discover tools with `source_list_tools` (pass `include_schemas: true` when inspecting arguments), then invoke `[read-only]` tools with `source_call_read_tool` and mutating tools with `source_call_tool`.\n",
    );

    if let Some(cfg) = cfg {
        out.push('\n');
        out.push_str("### Workspace Runtime\n\n");
        out.push_str(&format!("- **HTTP gateway:** `http://{}`\n", cfg.listen));
        match &cfg.resolver {
            ResolverMode::Path => {
                out.push_str("- **Routing:** `path` mode (`/<source>/<path>`)\n");
            }
            ResolverMode::Subdomain { suffix } => {
                out.push_str(&format!(
                    "- **Routing:** `subdomain` mode (`<source>.{}`)\n",
                    suffix.trim_start_matches('.')
                ));
            }
        }
        if cfg.mcp.enabled {
            let mut flags = Vec::new();
            if cfg.mcp.read_only {
                flags.push("read-only".to_owned());
            }
            if !cfg.mcp.allowed_sources.is_empty() {
                flags.push(format!(
                    "allowed sources: {}",
                    cfg.mcp.allowed_sources.join(", ")
                ));
            }
            let suffix = if flags.is_empty() {
                String::new()
            } else {
                format!(" ({})", flags.join("; "))
            };
            out.push_str(&format!(
                "- **MCP:** `POST /mcp` enabled{suffix}; local stdio available via `tacive mcp serve`\n"
            ));
        } else {
            out.push_str(
                "- **MCP:** `POST /mcp` disabled in config; use `tacive mcp serve --standalone` for local stdio\n",
            );
        }

        out.push('\n');
        out.push_str("### Configured Sources\n\n");
        if cfg.sources.is_empty() {
            out.push_str(
                "No sources configured yet. Run `tacive add` to add a source, then re-run `tacive agents --write`.\n",
            );
        } else {
            out.push_str("| Source | Kind | Access | Policy / Limits |\n");
            out.push_str("|---|---|---|---|\n");
            for (source_id, src) in &cfg.sources {
                let kind = describe_source_kind(cfg, src);
                let read_only = src
                    .settings
                    .get("read_only")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let access = match (read_only, src.allow_anonymous) {
                    (true, true) => "read-only, anonymous",
                    (true, false) => "read-only, auth required",
                    (false, true) => "anonymous",
                    (false, false) => "auth required",
                };
                let policy_label = if src.policy.is_some() {
                    "Mini-IAM policy"
                } else {
                    "default"
                };
                let rpm_suffix = src
                    .limits
                    .max_rpm
                    .map(|rpm| format!(", {rpm} rpm"))
                    .unwrap_or_default();
                let limits = format!(
                    "{policy_label}; max_concurrent={}{rpm_suffix}",
                    src.limits.max_concurrent
                );
                out.push_str(&format!(
                    "| `{}` | `{}` | {} | {} |\n",
                    escape_md_cell(source_id),
                    escape_md_cell(&kind),
                    access,
                    limits
                ));
            }
        }
    }

    out.push('\n');
    out.push_str("### Configuring `tacive`\n\n");
    out.push_str(
        "- **Bootstrap non-interactively:** Run `tacive init --yes` if `tacive.toml` does not exist yet.\n",
    );
    out.push_str(
        "- **Discover connector schemas:** Run `tacive connectors --json` to list slugs, settings fields, and `secret` fields.\n",
    );
    out.push_str(
        "- **Edit `tacive.toml` directly (`tacive add` is interactive):** Always store secrets in `.env` referenced via `*_env` fields (never inline secrets in `tacive.toml`, and never read `.env` to copy values); ask the operator to populate env vars or run `tacive connect <source>`.\n",
    );
    out.push_str(
        "- **Validate & refresh:** Run `tacive check --json`, test policies with `tacive explain -s <id> -a <action> -r <resource> --json`, and re-sync instructions with `tacive agents --write`.\n",
    );
    out.push_str(
        "- **Local MCP harness config:** `{\"mcpServers\":{\"tacive\":{\"command\":\"tacive\",\"args\":[\"mcp\",\"serve\"]}}}`\n",
    );
    out.push_str(
        "- **Docs:** [Agent Setup](https://github.com/tacive/tacive/blob/main/docs/agents.md) · [Configuration](https://github.com/tacive/tacive/blob/main/docs/configuration.md) · [Auth & Policies](https://github.com/tacive/tacive/blob/main/docs/auth-and-policies.md) · [Protocols](https://github.com/tacive/tacive/blob/main/docs/protocols.md)\n",
    );
    out.push_str(END_MARKER);
    out
}

fn collect_secret_file_list(cfg: Option<&TaciveConfig>) -> Vec<String> {
    let mut files = vec![".env".to_owned()];

    let vault_path = cfg
        .and_then(|c| c.vault_path.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(".tacive-vault.json");
    push_unique_path(&mut files, vault_path);

    let logs_path = cfg
        .and_then(|c| c.logs.file_path.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(".tacive-logs/");
    push_unique_path(&mut files, logs_path);

    files
}

fn push_unique_path(list: &mut Vec<String>, candidate: &str) {
    let normalized = candidate.strip_prefix("./").unwrap_or(candidate).to_owned();
    if !list.iter().any(|existing| existing == &normalized) {
        list.push(normalized);
    }
}

fn describe_source_kind(cfg: &TaciveConfig, src: &tacive_core::SourceConfig) -> String {
    let raw = src
        .connector
        .as_deref()
        .or(src.handler.as_deref())
        .unwrap_or("http");
    if raw == "sidecar"
        && let Some(sidecar_name) = src.settings.get("sidecar").and_then(|v| v.as_str())
        && let Some(sidecar) = cfg.sidecars.get(sidecar_name)
    {
        return format!("sidecar ({})", sidecar.mode.as_str());
    }
    raw.to_owned()
}

fn escape_md_cell(value: &str) -> String {
    value.replace('|', "\\|")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_workspace(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "tacive-agents-test-{label}-{}",
            uuid::Uuid::new_v4()
        ));
        fs::create_dir_all(&dir).expect("create temp workspace");
        dir
    }

    #[test]
    fn sync_creates_and_is_idempotent_on_rerun() {
        let dir = temp_workspace("idempotent");
        let target = dir.join("AGENTS.md");
        let block = render_agent_instructions(None);

        let first = sync_file(&target, &block).expect("initial sync succeeds");
        assert_eq!(first, SyncStatus::Created);
        let content = fs::read_to_string(&target).expect("read AGENTS.md");
        assert!(content.starts_with("# Agent Instructions\n\n<!-- tacive:begin -->"));
        assert!(content.trim_end().ends_with(END_MARKER));

        let second = sync_file(&target, &block).expect("rerun sync succeeds");
        assert_eq!(second, SyncStatus::Unchanged);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn merge_appends_and_updates_preserving_surrounding_prose() {
        let initial_user = "# Project Guide\n\nFollow Rust formatting rules.\n";
        let block_v1 = format!("{BEGIN_MARKER}\n## Using `tacive`\nv1\n{END_MARKER}");
        let (appended, status) =
            merge_managed_block(Some(initial_user), &block_v1).expect("append succeeds");
        assert_eq!(status, SyncStatus::Updated);
        assert!(appended.starts_with(initial_user));
        assert!(appended.contains(&block_v1));

        let with_footer = format!("{appended}\n## Local Notes\n\nKeep tests fast.\n");
        let block_v2 = format!("{BEGIN_MARKER}\n## Using `tacive`\nv2\n{END_MARKER}");
        let (updated, status2) =
            merge_managed_block(Some(&with_footer), &block_v2).expect("update succeeds");
        assert_eq!(status2, SyncStatus::Updated);
        assert!(updated.starts_with(initial_user));
        assert!(updated.contains(&block_v2));
        assert!(!updated.contains("v1"));
        assert!(updated.ends_with("\n## Local Notes\n\nKeep tests fast.\n"));

        let (unchanged, status3) =
            merge_managed_block(Some(&updated), &block_v2).expect("idempotent check");
        assert_eq!(status3, SyncStatus::Unchanged);
        assert_eq!(unchanged, updated);
    }

    #[test]
    fn merge_rejects_malformed_markers_without_touching_file() {
        let dir = temp_workspace("malformed");
        let cases = [
            format!("# Header\n{BEGIN_MARKER}\nmissing end\n"),
            format!("# Header\n{END_MARKER}\nmissing begin\n"),
            format!("# Header\n{END_MARKER}\n{BEGIN_MARKER}\nreversed\n"),
            format!("{BEGIN_MARKER}\n{BEGIN_MARKER}\n{END_MARKER}\n"),
            format!("{BEGIN_MARKER}\n{END_MARKER}\n{END_MARKER}\n"),
        ];

        for (idx, bad) in cases.iter().enumerate() {
            let path = dir.join(format!("BAD_{idx}.md"));
            fs::write(&path, bad).expect("write malformed file");
            let err = sync_file(&path, &render_agent_instructions(None))
                .expect_err("malformed markers must fail");
            assert!(!err.to_string().is_empty());
            let after = fs::read_to_string(&path).expect("read after error");
            assert_eq!(&after, bad);
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn check_mode_succeeds_when_synced_and_fails_on_missing_or_drift() {
        let dir = temp_workspace("check");
        let cfg_path = dir.join("tacive.toml");
        fs::write(
            &cfg_path,
            r#"
listen = "127.0.0.1:8080"

[sources.httpbin]
handler = "http"
origin = "https://httpbin.org"
allow_anonymous = true
"#,
        )
        .expect("write tacive.toml");

        let missing_err = run_agents(AgentsArgs {
            config: cfg_path.clone(),
            dir: Some(dir.clone()),
            targets: vec![AgentTarget::Agents],
            out: None,
            write: false,
            print: false,
            check: true,
        })
        .expect_err("check fails when AGENTS.md is missing");
        assert!(missing_err.to_string().contains("tacive agents --write"));

        run_agents(AgentsArgs {
            config: cfg_path.clone(),
            dir: Some(dir.clone()),
            targets: vec![AgentTarget::Agents],
            out: None,
            write: true,
            print: false,
            check: false,
        })
        .expect("write succeeds");

        run_agents(AgentsArgs {
            config: cfg_path.clone(),
            dir: Some(dir.clone()),
            targets: vec![AgentTarget::Agents],
            out: None,
            write: false,
            print: false,
            check: true,
        })
        .expect("check passes after write");

        // Drift config by adding a new source.
        fs::write(
            &cfg_path,
            r#"
listen = "127.0.0.1:8080"

[sources.httpbin]
handler = "http"
origin = "https://httpbin.org"
allow_anonymous = true

[sources.stripe-prod]
connector = "stripe"
"#,
        )
        .expect("update tacive.toml");

        let drift_err = run_agents(AgentsArgs {
            config: cfg_path,
            dir: Some(dir.clone()),
            targets: vec![AgentTarget::Agents],
            out: None,
            write: false,
            print: false,
            check: true,
        })
        .expect_err("check fails when AGENTS.md is out of date");
        assert!(drift_err.to_string().contains("out of date"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn renders_config_metadata_and_never_leaks_secrets_or_internal_hosts() {
        let toml = r#"
listen = "127.0.0.1:9095"
admin_token = "SECRET_ADMIN_TOKEN_123"
credentials_key = "SECRET_AES_CREDENTIALS_KEY_ABC"
vault_path = "./secrets/custom-vault.json"

[resolver]
mode = "subdomain"
suffix = "tacive.internal"

[logs]
file_path = "./audit/tacive-access.jsonl"

[mcp]
enabled = true
token = "SECRET_MCP_TOKEN_XYZ"
read_only = true
allowed_sources = ["httpbin", "pg-prod"]

[sidecars.jdbc]
url = "http://127.0.0.1:18082"
mode = "sql"
sql_dialect = "postgres"
token = "SECRET_SIDECAR_TOKEN_789"

[sources.httpbin]
handler = "http"
origin = "https://private-httpbin.internal.local"
allow_anonymous = true
api_keys = ["SECRET_CALLER_API_KEY_111"]

[sources.httpbin.limits]
max_concurrent = 12
max_rpm = 120

[sources.httpbin.policy]
allow = ["GET /secret-route-path"]

[sources.pg-prod]
connector = "postgres"

[sources.pg-prod.settings]
host = "pg-primary.secret.internal"
port = 5432
database = "prod_customers_db"
username = "pg_secret_user"
read_only = true

[sources.pg-prod.secret]
username = "pg_secret_user"
password = "SECRET_PG_PASSWORD_456"

[sources.stripe-prod]
connector = "stripe"

[sources.stripe-prod.oauth2]
client_id = "ca_secret_client_id"
client_secret = "SECRET_OAUTH_CLIENT_SECRET_000"
refresh_token = "SECRET_OAUTH_REFRESH_TOKEN_000"

[sources.github-mcp]
connector = "mcp"

[sources.github-mcp.settings]
url = "https://secret-mcp-upstream.internal/mcp"

[sources.github-mcp.secret]
token = "SECRET_GITHUB_PAT_999"

[sources.warehouse-jdbc]
connector = "sidecar"

[sources.warehouse-jdbc.settings]
sidecar = "jdbc"
read_only = true
config = { jdbcUrl = "jdbc:postgresql://secret-jdbc.internal:5432/analytics" }
"#;
        let cfg = TaciveConfig::from_toml_str(toml).expect("parse test config");
        let rendered = render_agent_instructions(Some(&cfg));

        assert!(rendered.contains("http://127.0.0.1:9095"));
        assert!(rendered.contains("`subdomain` mode (`<source>.tacive.internal`)"));
        assert!(rendered.contains("read-only; allowed sources: httpbin, pg-prod"));
        assert!(rendered.contains("`secrets/custom-vault.json`"));
        assert!(rendered.contains("`audit/tacive-access.jsonl`"));
        assert!(rendered.contains(
            "| `httpbin` | `http` | anonymous | Mini-IAM policy; max_concurrent=12, 120 rpm |"
        ));
        assert!(rendered.contains("| `pg-prod` | `postgres` | read-only, auth required |"));
        assert!(rendered.contains("| `github-mcp` | `mcp` | auth required |"));
        assert!(
            rendered.contains("| `warehouse-jdbc` | `sidecar (sql)` | read-only, auth required |")
        );

        let forbidden = [
            "SECRET_ADMIN_TOKEN_123",
            "SECRET_AES_CREDENTIALS_KEY_ABC",
            "SECRET_MCP_TOKEN_XYZ",
            "SECRET_SIDECAR_TOKEN_789",
            "SECRET_CALLER_API_KEY_111",
            "SECRET_PG_PASSWORD_456",
            "SECRET_OAUTH_CLIENT_SECRET_000",
            "SECRET_OAUTH_REFRESH_TOKEN_000",
            "SECRET_GITHUB_PAT_999",
            "private-httpbin.internal.local",
            "pg-primary.secret.internal",
            "prod_customers_db",
            "pg_secret_user",
            "ca_secret_client_id",
            "secret-mcp-upstream.internal",
            "secret-jdbc.internal",
            "127.0.0.1:18082",
            "secret-route-path",
        ];
        for sentinel in forbidden {
            assert!(
                !rendered.contains(sentinel),
                "rendered instructions must not contain `{sentinel}`"
            );
        }
    }

    #[test]
    fn optional_config_allows_missing_default_and_rejects_missing_explicit() {
        let dir = temp_workspace("opt-cfg");
        // Missing explicit path must error.
        let missing_custom = dir.join("missing.toml");
        let err =
            load_optional_config(&missing_custom).expect_err("explicit missing --config must fail");
        assert!(err.to_string().contains("not found"));

        // Default literal path `tacive.toml` renders generic instructions if absent in CWD,
        // so test render_agent_instructions(None) directly without mutating process CWD.
        let generic = render_agent_instructions(None);
        assert!(generic.contains(BEGIN_MARKER));
        assert!(generic.contains(END_MARKER));
        assert!(
            generic.contains("`tacive-vault.json`") || generic.contains("`.tacive-vault.json`")
        );
        assert!(!generic.contains("### Configured Sources"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn multi_target_creates_nested_dirs_and_deduplicates_paths() {
        let dir = temp_workspace("multi");
        let cfg_path = dir.join("tacive.toml");
        fs::write(&cfg_path, "listen = \"127.0.0.1:8080\"\n").expect("write tacive.toml");

        let custom = dir.join("nested/dir/custom-agents.md");
        let resolved = resolve_target_paths(
            &dir,
            &[AgentTarget::Agents, AgentTarget::All],
            Some(&custom),
        );
        assert_eq!(
            resolved,
            vec![
                dir.join("AGENTS.md"),
                dir.join("CLAUDE.md"),
                dir.join(".github/copilot-instructions.md"),
                custom.clone(),
            ]
        );

        run_agents(AgentsArgs {
            config: cfg_path,
            dir: Some(dir.clone()),
            targets: vec![AgentTarget::All],
            out: Some(custom.clone()),
            write: true,
            print: false,
            check: false,
        })
        .expect("multi-target write succeeds");

        assert!(dir.join("AGENTS.md").is_file());
        assert!(dir.join("CLAUDE.md").is_file());
        assert!(dir.join(".github/copilot-instructions.md").is_file());
        assert!(custom.is_file());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rendered_block_includes_configuring_guidance_and_docs_links() {
        let rendered = render_agent_instructions(None);
        for expected in [
            "### Configuring `tacive`",
            "tacive init --yes",
            "tacive connectors --json",
            "tacive check --json",
            "tacive explain",
            "tacive agents --write",
            "mcpServers",
            "https://github.com/tacive/tacive/blob/main/docs/agents.md",
        ] {
            assert!(
                rendered.contains(expected),
                "expected rendered instructions to include `{expected}`"
            );
        }
    }

    #[test]
    fn docs_agents_toml_recipes_parse_cleanly() {
        let recipes = r#"
[sources.stripe-prod]
connector = "stripe"
api_keys_env = "STRIPE_CALLER_KEYS"

[sources.stripe-prod.secret]
token_env = "STRIPE_SECRET_KEY"

[sources.stripe-prod.limits]
max_concurrent = 20
max_rpm = 1200

[sources.stripe-prod.policy]
allow = ["GET /v1/customers/**", "GET /v1/charges/**"]
deny = ["DELETE /**"]

[sources.internal-api]
handler = "http"
origin = "https://api.example.com"
auth = { type = "api_key", header = "x-api-key" }
api_keys_env = "INTERNAL_API_CALLER_KEYS"

[sources.internal-api.secret]
token_env = "INTERNAL_API_KEY"

[sources.internal-api.cache]
enabled = true
max_ttl_secs = 60

[sources.internal-api.policy]
allow = ["GET HEAD /v1/**"]
deny = ["DELETE /**"]

[[sources.internal-api.token_keys]]
kid = "k1"
public_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

[sources.pg-analytics]
connector = "postgres"

[sources.pg-analytics.settings]
host = "db.internal"
port = 5432
database = "analytics"
ssl_mode = "require"
read_only = true
default_schema = "public"

[sources.pg-analytics.secret]
username_env = "PG_USER"
password_env = "PG_PASSWORD"

[sources.pg-analytics.policy]
allow = ["sql:select public.*"]
deny = ["sql:* public.users_pii"]

[sources.github-mcp]
connector = "mcp"

[sources.github-mcp.settings]
url = "https://mcp.example.com/mcp"
pin_mode = "tofu"
tool_list_cache_ttl_secs = 60

[sources.github-mcp.secret]
token_env = "GITHUB_TOKEN"

[sources.github-mcp.policy]
allow = ["mcp:initialize", "mcp:tools/list", "mcp:tools/call tool:list_*"]
deny = ["mcp:tools/call tool:delete_*"]
"#;
        let cfg = TaciveConfig::from_toml_str(recipes).expect("all docs/agents.md recipes parse");
        assert_eq!(cfg.sources.len(), 4);
    }
}
