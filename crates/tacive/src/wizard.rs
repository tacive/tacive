//! `tacive add`: interactive wizard that walks through configuring a new source
//! (Plain HTTP + auth, Postgres, MySQL, MCP, Sidecar, or `.toml` connector)
//! and validates the resulting TOML via [`TaciveConfig`].

use std::io::Write;
use std::path::PathBuf;

use anyhow::{Context as _, bail};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use clap::Args;
use ed25519_dalek::SigningKey;
use ring::rand::{SecureRandom, SystemRandom};
use tacive_core::{ConnectorRegistry, TaciveConfig};
use tacive_sdk::{Connector, FormField};

#[cfg(test)]
use crate::prompt::LinePrompter;
use crate::prompt::{Prompter, SelectOption};
use crate::term::TermStyle;

const ADD_AFTER_LONG_HELP: &str = "\
Note for agents / automation:
  `tacive add` is an interactive wizard for humans. For non-interactive setup:
  1. Run `tacive connectors --json` to inspect connector slugs and required fields
  2. Edit `tacive.toml` directly (keep secrets in `.env` via `*_env` fields)
  3. Validate with `tacive check --json`

Docs: https://github.com/tacive/tacive/blob/main/docs/agents.md";

#[derive(Args, Debug, Clone)]
#[command(after_long_help = ADD_AFTER_LONG_HELP)]
pub struct AddArgs {
    /// Target tacive TOML config file (created if missing unless --print-only is set).
    #[arg(short, long, default_value = "tacive.toml")]
    pub config: PathBuf,
    /// Optional directory containing declarative `*.toml` connector templates.
    #[arg(long, default_value = "./connectors")]
    pub connectors_dir: PathBuf,
    /// Print generated TOML snippet to stdout without modifying `--config`.
    #[arg(long)]
    pub print_only: bool,
}

impl AddArgs {
    pub fn default_for_cli() -> Self {
        Self {
            config: PathBuf::from("tacive.toml"),
            connectors_dir: PathBuf::from("./connectors"),
            print_only: false,
        }
    }
}

pub struct Ed25519Pair {
    pub public_key: String,
    pub private_key: String,
}

pub fn generate_ed25519_pair() -> anyhow::Result<Ed25519Pair> {
    let rng = SystemRandom::new();
    let mut seed = [0u8; 32];
    rng.fill(&mut seed)
        .map_err(|_| anyhow::anyhow!("failed generating OS randomness"))?;
    let signing = SigningKey::from_bytes(&seed);
    Ok(Ed25519Pair {
        public_key: URL_SAFE_NO_PAD.encode(signing.verifying_key().as_bytes()),
        private_key: URL_SAFE_NO_PAD.encode(seed),
    })
}

pub fn run_add(args: AddArgs) -> anyhow::Result<()> {
    run_add_preselected(args, None)
}

pub fn run_add_preselected(
    args: AddArgs,
    preselected_connector: Option<&str>,
) -> anyhow::Result<()> {
    let mut reg = ConnectorRegistry::with_official();
    reg.load_dir(&args.connectors_dir)?;

    let (source_id, snippet) = crate::prompt::with_prompter(|prompter| {
        run_add_wizard_with(&reg, preselected_connector, prompter)
    })?;

    if args.print_only {
        let mut stdout = std::io::stdout();
        writeln!(stdout, "{snippet}")?;
        return Ok(());
    }

    let existing = if args.config.exists() {
        std::fs::read_to_string(&args.config)
            .with_context(|| format!("reading {}", args.config.display()))?
    } else {
        "listen = \"127.0.0.1:8080\"\nconnectors_dir = \"./connectors\"\n\n[resolver]\nmode = \"path\"\n\n".to_owned()
    };

    if args.config.exists() {
        let parsed = TaciveConfig::from_toml_str(&existing)?;
        if parsed.sources.contains_key(&source_id) {
            bail!(
                "source `{source_id}` already exists in {}",
                args.config.display()
            );
        }
    }

    let mut updated = existing;
    if !updated.ends_with('\n') {
        updated.push('\n');
    }
    if !updated.ends_with("\n\n") {
        updated.push('\n');
    }
    updated.push_str(&snippet);

    // Validate full file before writing cleanly
    let _validated = TaciveConfig::from_toml_str(&updated)?;
    crate::init::write_private_file(&args.config, updated.as_bytes())?;

    let mut stderr = std::io::stderr();
    let s = TermStyle::for_stderr();
    writeln!(stderr)?;
    writeln!(
        stderr,
        "  {} Added {} to {} {}",
        s.ok(),
        s.bold(&format!("[sources.{source_id}]")),
        args.config.display(),
        s.bold_green("(validated)")
    )?;
    writeln!(
        stderr,
        "  {} Check: {}  ·  Run: {}",
        s.arrow(),
        s.cyan(&format!("tacive check -c {}", args.config.display())),
        s.cyan(&format!("tacive serve -c {}", args.config.display()))
    )?;
    writeln!(stderr)?;
    Ok(())
}

/// Interactive wizard parameterized over [`Prompter`] for TTY/non-TTY + testability.
#[cfg_attr(not(test), allow(dead_code))]
pub fn run_add_wizard(
    registry: &ConnectorRegistry,
    prompter: &mut dyn Prompter,
) -> anyhow::Result<(String, String)> {
    run_add_wizard_with(registry, None, prompter)
}

pub fn run_add_wizard_with(
    registry: &ConnectorRegistry,
    preselected_connector: Option<&str>,
    prompter: &mut dyn Prompter,
) -> anyhow::Result<(String, String)> {
    let s = TermStyle::for_stderr();
    prompter.info("")?;
    prompter.info(&s.header("tacive add", &s.dim("configure a source")))?;
    prompter.info("")?;

    let manifests = registry.manifests();
    let choice = if let Some(slug) = preselected_connector {
        if slug == "http" {
            0
        } else {
            manifests
                .iter()
                .position(|m| m.slug == slug)
                .map(|idx| idx + 1)
                .ok_or_else(|| anyhow::anyhow!("unknown connector `{slug}`"))?
        }
    } else {
        let mut type_options = Vec::with_capacity(manifests.len() + 1);
        type_options.push(SelectOption {
            value: "http".to_owned(),
            label: "Plain HTTP API".to_owned(),
            badge: Some("http".to_owned()),
            detail: Some(
                "Custom upstream origin + outbound auth (bearer, API key, basic, OAuth2, AWS SigV4)"
                    .to_owned(),
            ),
        });
        for m in &manifests {
            type_options.push(SelectOption {
                value: m.slug.clone(),
                label: m.name.clone(),
                badge: Some(m.handler.clone()),
                detail: (!m.summary.is_empty()).then_some(m.summary.clone()),
            });
        }
        prompter.select("Source type", &type_options, true, None)?
    };

    let default_id = if choice == 0 {
        None
    } else {
        Some(manifests[choice - 1].slug.as_str())
    };
    let source_id = prompt_source_id(prompter, default_id)?;
    let env_prefix = source_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect::<String>();

    let mut source_tbl = toml::map::Map::new();

    if choice == 0 {
        source_tbl.insert("handler".to_owned(), toml::Value::String("http".to_owned()));
        let origin = prompt_url(
            prompter,
            "Upstream origin URL (e.g. https://api.example.com)",
        )?;
        source_tbl.insert("origin".to_owned(), toml::Value::String(origin));
        configure_plain_http_auth(&mut source_tbl, &env_prefix, prompter)?;
    } else {
        let manifest = &manifests[choice - 1];
        let conn = registry
            .get(&manifest.slug)
            .ok_or_else(|| anyhow::anyhow!("connector `{}` disappeared", manifest.slug))?;
        source_tbl.insert(
            "connector".to_owned(),
            toml::Value::String(manifest.slug.clone()),
        );
        configure_connector_fields(conn.as_ref(), &mut source_tbl, &env_prefix, prompter)?;
    }

    configure_caller_access(&mut source_tbl, &source_id, &env_prefix, prompter)?;

    let mut sources_map = toml::map::Map::new();
    sources_map.insert(source_id.clone(), toml::Value::Table(source_tbl));
    let mut root_map = toml::map::Map::new();
    root_map.insert("sources".to_owned(), toml::Value::Table(sources_map));

    let rendered = toml::to_string_pretty(&toml::Value::Table(root_map))?;
    TaciveConfig::from_toml_str(&rendered)
        .with_context(|| "generated source TOML failed TaciveConfig validation")?;

    Ok((source_id, rendered))
}

fn configure_plain_http_auth(
    source_tbl: &mut toml::map::Map<String, toml::Value>,
    env_prefix: &str,
    prompter: &mut dyn Prompter,
) -> anyhow::Result<()> {
    let auth_options = [
        SelectOption {
            value: "none".to_owned(),
            label: "None".to_owned(),
            badge: None,
            detail: Some("Forward caller requests without adding upstream auth".to_owned()),
        },
        SelectOption {
            value: "bearer".to_owned(),
            label: "Bearer token".to_owned(),
            badge: None,
            detail: Some("Authorization: Bearer <token> from Vault".to_owned()),
        },
        SelectOption {
            value: "api_key".to_owned(),
            label: "API key".to_owned(),
            badge: None,
            detail: Some("Custom HTTP header or query parameter".to_owned()),
        },
        SelectOption {
            value: "basic".to_owned(),
            label: "HTTP Basic".to_owned(),
            badge: None,
            detail: Some("Base64 username:password Authorization header".to_owned()),
        },
        SelectOption {
            value: "oauth2".to_owned(),
            label: "OAuth 2.0".to_owned(),
            badge: None,
            detail: Some("Single-flight refresh token grant managed in Vault".to_owned()),
        },
        SelectOption {
            value: "aws_sigv4".to_owned(),
            label: "AWS SigV4".to_owned(),
            badge: None,
            detail: Some("HMAC-SHA256 AWS Signature Version 4 signing".to_owned()),
        },
    ];

    let pick = prompter.select(
        "Outbound upstream auth",
        &auth_options,
        false,
        Some("bearer"),
    )?;
    let chosen_auth = &auth_options[pick].value;
    let mut auth_tbl = toml::map::Map::new();
    let mut secret_tbl = toml::map::Map::new();

    match chosen_auth.as_str() {
        "none" => return Ok(()),
        "bearer" => {
            auth_tbl.insert("type".to_owned(), toml::Value::String("bearer".to_owned()));
            let default_var = format!("{env_prefix}_UPSTREAM_TOKEN");
            let tok_env = prompt_required(
                prompter,
                "Env var holding upstream token",
                Some(&default_var),
            )?;
            secret_tbl.insert("token_env".to_owned(), toml::Value::String(tok_env));
        }
        "api_key" => {
            auth_tbl.insert("type".to_owned(), toml::Value::String("api_key".to_owned()));
            let placement_opts = [
                SelectOption {
                    value: "header".to_owned(),
                    label: "HTTP header (recommended)".to_owned(),
                    badge: None,
                    detail: None,
                },
                SelectOption {
                    value: "query".to_owned(),
                    label: "URL query parameter".to_owned(),
                    badge: None,
                    detail: None,
                },
            ];
            let p_idx =
                prompter.select("API key placement", &placement_opts, false, Some("header"))?;
            if placement_opts[p_idx].value == "query" {
                let qp = prompt_required(prompter, "Query parameter name (e.g. api_key)", None)?;
                auth_tbl.insert("query_param".to_owned(), toml::Value::String(qp));
            } else {
                let hdr = prompt_required(prompter, "Header name", Some("x-api-key"))?;
                auth_tbl.insert("header".to_owned(), toml::Value::String(hdr));
                if let Some(prefix) =
                    prompter.input("Header value prefix (e.g. 'SSWS ')", None, false, None)?
                {
                    auth_tbl.insert("prefix".to_owned(), toml::Value::String(prefix));
                }
            }
            let default_var = format!("{env_prefix}_API_KEY");
            let tok_env = prompt_required(prompter, "Env var holding API key", Some(&default_var))?;
            secret_tbl.insert("token_env".to_owned(), toml::Value::String(tok_env));
        }
        "basic" => {
            auth_tbl.insert("type".to_owned(), toml::Value::String("basic".to_owned()));
            let u_def = format!("{env_prefix}_USERNAME");
            let p_def = format!("{env_prefix}_PASSWORD");
            let user_env = prompt_required(prompter, "Env var holding username", Some(&u_def))?;
            let pass_env = prompt_required(prompter, "Env var holding password", Some(&p_def))?;
            secret_tbl.insert("username_env".to_owned(), toml::Value::String(user_env));
            secret_tbl.insert("password_env".to_owned(), toml::Value::String(pass_env));
        }
        "oauth2" => {
            auth_tbl.insert("type".to_owned(), toml::Value::String("oauth2".to_owned()));
            let mut oauth_tbl = toml::map::Map::new();
            let token_url = prompt_url(prompter, "OAuth2 token endpoint URL")?;
            oauth_tbl.insert("token_url".to_owned(), toml::Value::String(token_url));
            oauth_tbl.insert(
                "client_id_env".to_owned(),
                toml::Value::String(prompt_required(
                    prompter,
                    "Env var holding client_id",
                    Some(&format!("{env_prefix}_CLIENT_ID")),
                )?),
            );
            oauth_tbl.insert(
                "client_secret_env".to_owned(),
                toml::Value::String(prompt_required(
                    prompter,
                    "Env var holding client_secret",
                    Some(&format!("{env_prefix}_CLIENT_SECRET")),
                )?),
            );
            if let Some(rt_env) = prompter.input(
                "Env var holding initial refresh_token (blank if using `tacive connect`)",
                None,
                false,
                None,
            )? {
                oauth_tbl.insert("refresh_token_env".to_owned(), toml::Value::String(rt_env));
            }
            source_tbl.insert("oauth2".to_owned(), toml::Value::Table(oauth_tbl));
        }
        "aws_sigv4" => {
            auth_tbl.insert(
                "type".to_owned(),
                toml::Value::String("aws_sigv4".to_owned()),
            );
            let region = prompt_required(prompter, "AWS region", Some("us-east-1"))?;
            let service = prompt_required(prompter, "AWS service (e.g. s3, bedrock)", None)?;
            auth_tbl.insert("region".to_owned(), toml::Value::String(region));
            auth_tbl.insert("service".to_owned(), toml::Value::String(service));
            secret_tbl.insert(
                "access_key_id_env".to_owned(),
                toml::Value::String(prompt_required(
                    prompter,
                    "Env var holding AWS access_key_id",
                    Some(&format!("{env_prefix}_AWS_ACCESS_KEY_ID")),
                )?),
            );
            secret_tbl.insert(
                "secret_access_key_env".to_owned(),
                toml::Value::String(prompt_required(
                    prompter,
                    "Env var holding AWS secret_access_key",
                    Some(&format!("{env_prefix}_AWS_SECRET_ACCESS_KEY")),
                )?),
            );
        }
        _ => {}
    }

    source_tbl.insert("auth".to_owned(), toml::Value::Table(auth_tbl));
    if !secret_tbl.is_empty() {
        source_tbl.insert("secret".to_owned(), toml::Value::Table(secret_tbl));
    }
    Ok(())
}

fn secret_env_key(field_name: &str) -> Option<&'static str> {
    match field_name {
        "token" => Some("token_env"),
        "username" => Some("username_env"),
        "password" => Some("password_env"),
        "access_key_id" => Some("access_key_id_env"),
        "secret_access_key" => Some("secret_access_key_env"),
        "session_token" => Some("session_token_env"),
        _ => None,
    }
}

fn configure_connector_fields(
    conn: &dyn Connector,
    source_tbl: &mut toml::map::Map<String, toml::Value>,
    env_prefix: &str,
    prompter: &mut dyn Prompter,
) -> anyhow::Result<()> {
    let manifest = conn.manifest();
    let mut json_inputs = serde_json::Map::new();
    let mut toml_settings = toml::map::Map::new();

    let (secret_fields, non_secret_fields): (Vec<&FormField>, Vec<&FormField>) =
        manifest.fields.iter().partition(|f| f.kind == "secret");

    for field in non_secret_fields {
        if let Some((jval, tval)) = prompt_form_field(field, prompter)? {
            json_inputs.insert(field.name.clone(), jval);
            toml_settings.insert(field.name.clone(), tval);
        }
    }

    conn.resolve(&serde_json::Value::Object(json_inputs))
        .map_err(|e| anyhow::anyhow!("connector validation failed: {e}"))?;

    if !toml_settings.is_empty() {
        source_tbl.insert("settings".to_owned(), toml::Value::Table(toml_settings));
    }

    let mut secret_tbl = toml::map::Map::new();
    if !secret_fields.is_empty() {
        for field in secret_fields {
            let Some(env_key) = secret_env_key(&field.name) else {
                continue;
            };
            let default_var = format!("{env_prefix}_{}", field.name.to_ascii_uppercase());
            if field.required {
                let var = prompt_required(
                    prompter,
                    &format!("Env var holding {}", field.label),
                    Some(&default_var),
                )?;
                secret_tbl.insert(env_key.to_owned(), toml::Value::String(var));
            } else if let Some(var) = prompter.input(
                &format!("Env var holding {} (e.g. {default_var})", field.label),
                None,
                false,
                None,
            )? {
                secret_tbl.insert(env_key.to_owned(), toml::Value::String(var));
            }
        }
    } else if matches!(manifest.handler.as_str(), "postgres" | "mysql") {
        if let Some(u) = prompter.input(
            &format!("Env var for DB username (e.g. {env_prefix}_DB_USER)"),
            None,
            false,
            None,
        )? {
            secret_tbl.insert("username_env".to_owned(), toml::Value::String(u));
        }
        let pass_var = prompt_required(
            prompter,
            "Env var holding DB password",
            Some(&format!("{env_prefix}_DB_PASSWORD")),
        )?;
        secret_tbl.insert("password_env".to_owned(), toml::Value::String(pass_var));
    } else if !manifest.needs_login_uri
        && let Some(tok_env) = prompter.input(
            &format!("Env var for upstream secret token (e.g. {env_prefix}_TOKEN)"),
            None,
            false,
            None,
        )?
    {
        secret_tbl.insert("token_env".to_owned(), toml::Value::String(tok_env));
    }

    if !secret_tbl.is_empty() {
        source_tbl.insert("secret".to_owned(), toml::Value::Table(secret_tbl));
    }

    if manifest.needs_login_uri && !source_tbl.contains_key("oauth2") {
        let mut oauth_tbl = toml::map::Map::new();
        oauth_tbl.insert(
            "client_id_env".to_owned(),
            toml::Value::String(prompt_required(
                prompter,
                "Env var holding OAuth client_id",
                Some(&format!("{env_prefix}_CLIENT_ID")),
            )?),
        );
        oauth_tbl.insert(
            "client_secret_env".to_owned(),
            toml::Value::String(prompt_required(
                prompter,
                "Env var holding OAuth client_secret",
                Some(&format!("{env_prefix}_CLIENT_SECRET")),
            )?),
        );
        if let Some(rt_env) = prompter.input(
            "Env var holding initial refresh_token (blank if using `tacive connect`)",
            None,
            false,
            None,
        )? {
            oauth_tbl.insert("refresh_token_env".to_owned(), toml::Value::String(rt_env));
        }
        source_tbl.insert("oauth2".to_owned(), toml::Value::Table(oauth_tbl));
    }

    Ok(())
}

fn configure_caller_access(
    source_tbl: &mut toml::map::Map<String, toml::Value>,
    source_id: &str,
    env_prefix: &str,
    prompter: &mut dyn Prompter,
) -> anyhow::Result<()> {
    let access_options = [
        SelectOption {
            value: "api_keys_env".to_owned(),
            label: "API keys from env var".to_owned(),
            badge: None,
            detail: Some("Comma-separated caller bearer keys read from environment".to_owned()),
        },
        SelectOption {
            value: "token_keys".to_owned(),
            label: "Generate Ed25519 signing keypair".to_owned(),
            badge: None,
            detail: Some("Asymmetric `tc_at_` caller tokens with expiry & Mini-IAM".to_owned()),
        },
        SelectOption {
            value: "allow_anonymous".to_owned(),
            label: "Open local access (dev only)".to_owned(),
            badge: None,
            detail: Some("Allow unauthenticated callers on localhost".to_owned()),
        },
    ];

    let pick = prompter.select(
        "Caller access control",
        &access_options,
        false,
        Some("api_keys_env"),
    )?;
    match access_options[pick].value.as_str() {
        "api_keys_env" => {
            let var = prompt_required(
                prompter,
                "Env var holding caller API keys",
                Some(&format!("{env_prefix}_CALLER_KEYS")),
            )?;
            source_tbl.insert("api_keys_env".to_owned(), toml::Value::String(var));
        }
        "token_keys" => {
            let pair = generate_ed25519_pair()?;
            let mut tk = toml::map::Map::new();
            tk.insert("kid".to_owned(), toml::Value::String("k1".to_owned()));
            tk.insert(
                "public_key".to_owned(),
                toml::Value::String(pair.public_key),
            );
            source_tbl.insert(
                "token_keys".to_owned(),
                toml::Value::Array(vec![toml::Value::Table(tk)]),
            );
            prompter.info("")?;
            prompter.info(&format!(
                "  Generated Ed25519 signing keypair for `{source_id}` (save private_key!):"
            ))?;
            prompter.info(&format!("    private_key: {}", pair.private_key))?;
            prompter.info(&format!(
                "    Mint tokens: tacive token mint --source {source_id} --private-key {}",
                pair.private_key
            ))?;
        }
        _ => {
            source_tbl.insert("allow_anonymous".to_owned(), toml::Value::Boolean(true));
        }
    }
    Ok(())
}

fn prompt_form_field(
    field: &FormField,
    prompter: &mut dyn Prompter,
) -> anyhow::Result<Option<(serde_json::Value, toml::Value)>> {
    if !field.options.is_empty() {
        let opts: Vec<SelectOption> = field
            .options
            .iter()
            .map(|(val, label)| SelectOption {
                value: val.clone(),
                label: label.clone(),
                badge: None,
                detail: None,
            })
            .collect();
        let idx = prompter.select(
            &field.label,
            &opts,
            opts.len() > 8,
            field.default.as_deref(),
        )?;
        let val = opts[idx].value.clone();
        return Ok(Some((
            serde_json::Value::String(val.clone()),
            toml::Value::String(val),
        )));
    }

    if field.kind == "boolean" {
        let def_bool = field
            .default
            .as_deref()
            .is_some_and(|d| matches!(d.to_ascii_lowercase().as_str(), "true" | "1" | "yes" | "y"));
        let chosen = prompter.confirm(&field.label, def_bool)?;
        return Ok(Some((
            serde_json::Value::Bool(chosen),
            toml::Value::Boolean(chosen),
        )));
    }

    loop {
        let Some(effective) = prompter.input(
            &field.label,
            field.default.as_deref(),
            field.required,
            field.hint.as_deref(),
        )?
        else {
            return Ok(None);
        };

        match field.kind.as_str() {
            "number" => {
                if let Ok(n) = effective.parse::<i64>() {
                    return Ok(Some((
                        serde_json::Value::Number(n.into()),
                        toml::Value::Integer(n),
                    )));
                }
                prompter.warn("Expected an integer number.")?;
            }
            "textarea" if effective.starts_with('{') => {
                if let Ok(jval) = serde_json::from_str::<serde_json::Value>(&effective)
                    && let Ok(tval) = toml::Value::try_from(jval.clone())
                {
                    return Ok(Some((jval, tval)));
                }
                return Ok(Some((
                    serde_json::Value::String(effective.clone()),
                    toml::Value::String(effective),
                )));
            }
            _ => {
                return Ok(Some((
                    serde_json::Value::String(effective.clone()),
                    toml::Value::String(effective),
                )));
            }
        }
    }
}

fn prompt_source_id(
    prompter: &mut dyn Prompter,
    default_id: Option<&str>,
) -> anyhow::Result<String> {
    let prompt_label = if default_id.is_some() {
        "Source ID"
    } else {
        "Source ID (e.g. my-api, stripe-prod)"
    };
    loop {
        if let Some(id) = prompter.input(prompt_label, default_id, true, None)?
            && !id.is_empty()
            && !id.starts_with("__")
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Ok(id);
        }
        prompter.warn(
            "Invalid source ID: use ASCII letters/numbers/`-`/`_`/`.` and do not start with `__`.",
        )?;
    }
}

fn prompt_url(prompter: &mut dyn Prompter, label: &str) -> anyhow::Result<String> {
    loop {
        let raw = prompt_required(prompter, label, None)?;
        if raw.starts_with("http://") || raw.starts_with("https://") {
            return Ok(raw);
        }
        prompter.warn("URL must start with `http://` or `https://`.")?;
    }
}

fn prompt_required(
    prompter: &mut dyn Prompter,
    label: &str,
    default: Option<&str>,
) -> anyhow::Result<String> {
    prompter
        .input(label, default, true, None)?
        .ok_or_else(|| anyhow::anyhow!("missing required value for `{label}`"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn wizard_builds_valid_aws_sigv4_http_source_with_token_keys() {
        let reg = ConnectorRegistry::with_official();
        assert!(!reg.manifests().is_empty());

        // Plain HTTP -> source ID -> AWS SigV4 -> Ed25519 token_keys
        let script = [
            "http",
            "bedrock-prod",
            "https://bedrock-runtime.us-east-1.amazonaws.com",
            "aws_sigv4",
            "",        // region default us-east-1
            "bedrock", // service
            "",        // AKID env default
            "",        // Secret env default
            "token_keys",
        ]
        .join("\n")
            + "\n";

        let mut reader = Cursor::new(script.into_bytes());
        let mut sink = Vec::new();
        let mut prompter = LinePrompter::new(&mut reader, &mut sink);
        let (id, rendered) = run_add_wizard(&reg, &mut prompter).unwrap();
        assert_eq!(id, "bedrock-prod");
        let cfg = TaciveConfig::from_toml_str(&rendered).expect("generated TOML parses cleanly");
        assert!(cfg.sources.contains_key("bedrock-prod"));
        assert_eq!(cfg.sources["bedrock-prod"].token_keys.len(), 1);
    }

    #[cfg(feature = "postgres")]
    #[test]
    fn wizard_builds_valid_postgres_connector_source() {
        let reg = ConnectorRegistry::with_official();

        let script = [
            "postgres",
            "pg-main",
            "db.internal", // host
            "5432",        // port
            "analytics",   // database
            "",            // username
            "disable",     // ssl_mode
            "yes",         // read_only confirm
            "public",      // default_schema
            "15000",       // statement_timeout_ms
            "",            // ca_cert_pem optional
            "PG_USER",     // secret.username_env
            "",            // secret.password_env default
            "allow_anonymous",
        ]
        .join("\n")
            + "\n";

        let mut reader = Cursor::new(script.into_bytes());
        let mut sink = Vec::new();
        let mut prompter = LinePrompter::new(&mut reader, &mut sink);
        let (id, rendered) = run_add_wizard(&reg, &mut prompter).unwrap();
        assert_eq!(id, "pg-main");
        let cfg = TaciveConfig::from_toml_str(&rendered).expect("generated postgres TOML parses");
        assert_eq!(
            cfg.sources["pg-main"].connector.as_deref(),
            Some("postgres")
        );
        assert_eq!(cfg.sources["pg-main"].settings["read_only"], true);
    }

    #[test]
    fn wizard_builds_bundled_shopify_source_with_secret_env_not_in_settings() {
        let reg = ConnectorRegistry::with_official();

        let script = [
            "shopify",
            "shopify-main",
            "acme-store", // shop subdomain
            "",           // secret.token_env default SHOPIFY_MAIN_TOKEN
            "allow_anonymous",
        ]
        .join("\n")
            + "\n";

        let mut reader = Cursor::new(script.into_bytes());
        let mut sink = Vec::new();
        let mut prompter = LinePrompter::new(&mut reader, &mut sink);
        let (id, rendered) = run_add_wizard(&reg, &mut prompter).unwrap();
        assert_eq!(id, "shopify-main");

        let cfg = TaciveConfig::from_toml_str(&rendered).expect("generated shopify TOML parses");
        let src = &cfg.sources["shopify-main"];
        assert_eq!(src.connector.as_deref(), Some("shopify"));
        assert_eq!(src.settings["shop"], "acme-store");
        assert!(
            src.settings.get("token").is_none(),
            "secret fields must never be written into [settings]"
        );
        assert_eq!(
            src.secret.as_ref().and_then(|s| s.token_env.as_deref()),
            Some("SHOPIFY_MAIN_TOKEN")
        );
    }
}
