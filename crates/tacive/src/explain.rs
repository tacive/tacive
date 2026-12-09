//! `tacive explain`: dry-run Mini-IAM policy checks offline against `tacive.toml`
//! or live against `POST /__admin/sources/{id}/policy/explain`.

use std::collections::BTreeMap;
use std::path::PathBuf;

use anyhow::{Context as _, bail};
use clap::Args;
use tacive_core::policy::evaluate_token_allow_only;
use tacive_core::{CompiledPolicy, TaciveConfig};
use tacive_sdk::{CallerIdentity, PolicyDecision, PolicyInput};

use crate::admin_client::AdminClient;
use crate::term::TermStyle;

#[derive(Args, Debug)]
pub struct ExplainArgs {
    /// Source ID to evaluate against (prompted interactively on a TTY if omitted).
    #[arg(short, long)]
    pub source: Option<String>,
    /// Protocol action (e.g. `http:DELETE`, `sql:select`, `mcp:tools/call`).
    #[arg(short, long)]
    pub action: Option<String>,
    /// Target resource (repeatable, e.g. `/delete`, `public.users_pii`, `tool:create_issue`).
    #[arg(short, long = "resource")]
    pub resources: Vec<String>,
    /// Policy attribute in `key=value` form (repeatable; values parsed as JSON or string).
    #[arg(long = "attr")]
    pub attrs: Vec<String>,
    /// Simulated caller subject (`sub`).
    #[arg(long)]
    pub subject: Option<String>,
    /// Simulated caller IP address.
    #[arg(long)]
    pub ip: Option<String>,
    /// Simulate a read-only caller token (`ro = true`).
    #[arg(long)]
    pub read_only: bool,
    /// Simulated principal grant selector (repeatable, e.g. `--principal group:ops`).
    #[arg(long = "principal")]
    pub principals: Vec<String>,
    /// Simulated limiting `via` grant selector (repeatable).
    #[arg(long)]
    pub via: Vec<String>,
    /// Simulated inline token `allow` shorthand (repeatable).
    #[arg(long)]
    pub allow: Vec<String>,
    /// Config TOML file path used when `--url` is omitted.
    #[arg(short, long, default_value = "tacive.toml")]
    pub config: PathBuf,
    /// Optional running tacive gateway URL (e.g. http://127.0.0.1:8080) to evaluate live.
    #[arg(long)]
    pub url: Option<String>,
    /// Admin bearer token for live evaluation (or set `TACIVE_ADMIN_TOKEN`).
    #[arg(long)]
    pub admin_token: Option<String>,
    /// Output full JSON decision.
    #[arg(long)]
    pub json: bool,
}

#[cfg(feature = "tui")]
impl ExplainArgs {
    pub fn default_for_cli() -> Self {
        Self {
            source: None,
            action: None,
            resources: Vec::new(),
            attrs: Vec::new(),
            subject: None,
            ip: None,
            read_only: false,
            principals: Vec::new(),
            via: Vec::new(),
            allow: Vec::new(),
            config: PathBuf::from("tacive.toml"),
            url: None,
            admin_token: None,
            json: false,
        }
    }
}

pub fn parse_attr_pairs(pairs: &[String]) -> anyhow::Result<BTreeMap<String, serde_json::Value>> {
    let mut map = BTreeMap::new();
    for raw in pairs {
        let Some((k, v)) = raw.split_once('=') else {
            bail!("invalid `--attr` `{raw}`: expected `key=value`");
        };
        let key = k.trim();
        if key.is_empty() {
            bail!("invalid `--attr` `{raw}`: attribute key cannot be empty");
        }
        let val_trimmed = v.trim();
        let parsed = serde_json::from_str::<serde_json::Value>(val_trimmed)
            .unwrap_or_else(|_| serde_json::Value::String(val_trimmed.to_owned()));
        map.insert(key.to_owned(), parsed);
    }
    Ok(map)
}

pub fn evaluate_offline(args: &ExplainArgs) -> anyhow::Result<PolicyDecision> {
    let source_id = args
        .source
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("missing required `--source`"))?;
    let action = args
        .action
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("missing required `--action`"))?;
    let cfg = TaciveConfig::from_file(&args.config)?;
    let Some(src) = cfg.sources.get(source_id) else {
        bail!(
            "source `{}` was not found in {}",
            source_id,
            args.config.display()
        );
    };

    let attrs = parse_attr_pairs(&args.attrs)?;
    let resources = if args.resources.is_empty() {
        vec!["*".to_owned()]
    } else {
        args.resources.clone()
    };

    let caller = CallerIdentity {
        subject: args.subject.clone(),
        key_id: None,
        key_label: None,
        token_id: None,
        read_only: args.read_only,
        peer_ip: args.ip.clone(),
        principals: args.principals.clone(),
        via: args.via.clone(),
        token_allow: args.allow.clone(),
        claims: BTreeMap::new(),
    };

    let input = PolicyInput {
        action: action.to_owned(),
        resources,
        attrs,
    };

    let decision = match &src.policy {
        Some(raw_policy) => {
            let compiled = CompiledPolicy::compile(raw_policy)
                .map_err(|e| anyhow::anyhow!("compiling source policy: {e}"))?;
            compiled.evaluate(&caller, &input)
        }
        None => evaluate_token_allow_only(&caller, &input),
    };

    Ok(decision)
}

fn infer_source_handler(config_path: &PathBuf, source_id: &str) -> String {
    let Ok(cfg) = TaciveConfig::from_file(config_path) else {
        return "http".to_owned();
    };
    let Some(src) = cfg.sources.get(source_id) else {
        return "http".to_owned();
    };
    let raw = src
        .connector
        .as_deref()
        .or(src.handler.as_deref())
        .unwrap_or("http");
    match raw {
        "postgres" | "mysql" => "sql".to_owned(),
        "mcp" => "mcp".to_owned(),
        _ => "http".to_owned(),
    }
}

fn prompt_missing_explain_fields(args: &mut ExplainArgs, source_id: &str) -> anyhow::Result<()> {
    use crate::prompt::{SelectOption, with_prompter};

    let kind = infer_source_handler(&args.config, source_id);
    let action_opts: Vec<SelectOption> = match kind.as_str() {
        "sql" => vec![
            SelectOption {
                value: "sql:select".to_owned(),
                label: "Read query (SELECT)".to_owned(),
                badge: Some("read".to_owned()),
                detail: None,
            },
            SelectOption {
                value: "sql:insert".to_owned(),
                label: "Insert row (INSERT)".to_owned(),
                badge: Some("write".to_owned()),
                detail: None,
            },
            SelectOption {
                value: "sql:update".to_owned(),
                label: "Update row (UPDATE)".to_owned(),
                badge: Some("write".to_owned()),
                detail: None,
            },
            SelectOption {
                value: "sql:delete".to_owned(),
                label: "Delete row (DELETE)".to_owned(),
                badge: Some("write".to_owned()),
                detail: None,
            },
            SelectOption {
                value: "sql:ddl".to_owned(),
                label: "Schema DDL (ALTER/DROP)".to_owned(),
                badge: Some("admin".to_owned()),
                detail: None,
            },
            SelectOption {
                value: "custom".to_owned(),
                label: "Enter custom action…".to_owned(),
                badge: None,
                detail: None,
            },
        ],
        "mcp" => vec![
            SelectOption {
                value: "mcp:tools/list".to_owned(),
                label: "List available tools".to_owned(),
                badge: Some("read".to_owned()),
                detail: None,
            },
            SelectOption {
                value: "mcp:tools/call".to_owned(),
                label: "Invoke an MCP tool".to_owned(),
                badge: Some("call".to_owned()),
                detail: None,
            },
            SelectOption {
                value: "custom".to_owned(),
                label: "Enter custom action…".to_owned(),
                badge: None,
                detail: None,
            },
        ],
        _ => vec![
            SelectOption {
                value: "http:GET".to_owned(),
                label: "HTTP GET".to_owned(),
                badge: Some("read".to_owned()),
                detail: None,
            },
            SelectOption {
                value: "http:POST".to_owned(),
                label: "HTTP POST".to_owned(),
                badge: Some("write".to_owned()),
                detail: None,
            },
            SelectOption {
                value: "http:PUT".to_owned(),
                label: "HTTP PUT".to_owned(),
                badge: Some("write".to_owned()),
                detail: None,
            },
            SelectOption {
                value: "http:PATCH".to_owned(),
                label: "HTTP PATCH".to_owned(),
                badge: Some("write".to_owned()),
                detail: None,
            },
            SelectOption {
                value: "http:DELETE".to_owned(),
                label: "HTTP DELETE".to_owned(),
                badge: Some("write".to_owned()),
                detail: None,
            },
            SelectOption {
                value: "custom".to_owned(),
                label: "Enter custom action…".to_owned(),
                badge: None,
                detail: None,
            },
        ],
    };

    let default_resource = match kind.as_str() {
        "sql" => "public.orders",
        "mcp" => "tool:example",
        _ => "/",
    };

    with_prompter(|p| {
        if args.action.is_none() {
            let idx = p.select("Action", &action_opts, false, None)?;
            let chosen = if action_opts[idx].value == "custom" {
                p.input("Action", None, true, None)?
                    .ok_or_else(|| anyhow::anyhow!("missing action"))?
            } else {
                action_opts[idx].value.clone()
            };
            args.action = Some(chosen);
        }
        if args.resources.is_empty()
            && let Some(res) = p.input("Resource", Some(default_resource), true, None)?
        {
            args.resources = vec![res];
        }
        if !args.read_only {
            args.read_only = p.confirm("Simulate read-only token?", false)?;
        }
        Ok(())
    })
}

pub async fn run_explain(mut args: ExplainArgs) -> anyhow::Result<PolicyDecision> {
    if args.source.is_none() {
        if !crate::prompt::is_interactive_tty() {
            bail!(
                "missing required `--source` (pass `--source <id>` or run interactively on a TTY)"
            );
        }
        let picked_source = if args.url.is_some() {
            let admin = AdminClient::from_args(args.url.as_deref(), args.admin_token.as_deref())?;
            crate::prompt::pick_source_from_admin(&admin, Some(&args.config)).await?
        } else {
            crate::prompt::with_prompter(|p| {
                crate::prompt::pick_source_from_config(&args.config, p, |_, _| true)
            })?
        };
        args.source = Some(picked_source);
    }

    let source_id = args.source.clone().unwrap();
    if args.action.is_none() {
        if !crate::prompt::is_interactive_tty() {
            bail!(
                "missing required `--action` (pass `--action <act>` or run interactively on a TTY)"
            );
        }
        prompt_missing_explain_fields(&mut args, &source_id)?;
    }

    let action_str = args.action.clone().unwrap();
    let decision = if args.url.is_some() {
        let attrs = parse_attr_pairs(&args.attrs)?;
        let admin = AdminClient::from_args(args.url.as_deref(), args.admin_token.as_deref())?;
        let payload = serde_json::json!({
            "action": action_str,
            "resources": args.resources,
            "attrs": attrs,
            "subject": args.subject,
            "ip": args.ip,
            "read_only": args.read_only,
            "principals": args.principals,
            "via": args.via,
            "token_allow": args.allow,
        });
        let resp = admin
            .post_json(
                &format!("/__admin/sources/{source_id}/policy/explain"),
                &payload,
            )
            .await?;
        serde_json::from_value(resp["decision"].clone())
            .context("decoding `decision` from /policy/explain response")?
    } else {
        evaluate_offline(&args)?
    };

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "sourceId": source_id,
                "decision": decision,
            }))?
        );
    } else {
        let s = TermStyle::for_stdout();
        let verdict = if decision.allowed {
            format!("{} {}", s.ok(), s.bold_green("ALLOW"))
        } else {
            format!("{} {}", s.err(), s.bold_red("DENY"))
        };
        let target = if args.resources.is_empty() {
            "/".to_owned()
        } else {
            args.resources.join(", ")
        };
        println!();
        println!(
            "  {verdict}  {} {} {}",
            s.bold(&source_id),
            s.dim("·"),
            s.cyan(&format!("{action_str} {target}"))
        );
        println!();
        println!("{}", s.kv("Effect", &decision.effect.to_string()));
        if let Some(stmt) = decision
            .matched_description
            .as_deref()
            .or(decision.matched_statement_id.as_deref())
        {
            println!("{}", s.kv("Statement", stmt));
        }
        println!("{}", s.kv("Reason", &decision.reason));
        println!();
    }

    Ok(decision)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_args(action: &str, resource: &str) -> ExplainArgs {
        let example = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tacive.example.toml");
        ExplainArgs {
            source: Some("httpbin".to_owned()),
            action: Some(action.to_owned()),
            resources: vec![resource.to_owned()],
            attrs: Vec::new(),
            subject: None,
            ip: None,
            read_only: false,
            principals: Vec::new(),
            via: Vec::new(),
            allow: Vec::new(),
            config: example,
            url: None,
            admin_token: None,
            json: false,
        }
    }

    #[test]
    fn parses_typed_json_and_string_attrs() {
        let parsed = parse_attr_pairs(&[
            "http.json.amount=500".to_owned(),
            "caller.vip=true".to_owned(),
            "mcp.arg.repo=org/public".to_owned(),
        ])
        .unwrap();
        assert_eq!(parsed["http.json.amount"], serde_json::json!(500));
        assert_eq!(parsed["caller.vip"], serde_json::json!(true));
        assert_eq!(parsed["mcp.arg.repo"], serde_json::json!("org/public"));
    }

    #[test]
    fn evaluates_example_toml_offline() {
        let allow_res = evaluate_offline(&base_args("http:GET", "/get")).unwrap();
        assert!(allow_res.allowed);
        assert_eq!(allow_res.effect, "allow");

        let deny_res = evaluate_offline(&base_args("http:DELETE", "/delete")).unwrap();
        assert!(!deny_res.allowed);
        assert_eq!(deny_res.effect, "deny");
    }
}
