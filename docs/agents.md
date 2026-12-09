# Agent Setup & Configuration Guide

Use this guide when an AI coding agent has the `tacive` CLI installed and needs to bootstrap, configure, validate, or connect to `tacive` non-interactively.

---

## 1. Non-Interactive Setup Workflow

1. **Initialize the workspace:**
   ```bash
   tacive init --yes
   # Or omit the starter `httpbin` playground source:
   tacive init --yes --no-playground
   ```
   This generates `.env` (`0600` with `TACIVE_ADMIN_TOKEN`, `TACIVE_MCP_TOKEN`, `TACIVE_CREDENTIALS_KEY`, `TACIVE_URL`), `tacive.toml`, and `.gitignore` entries.

2. **Discover available connectors & schemas:**
   ```bash
   tacive connectors --json
   ```
   Returns every built-in and declarative connector's `slug`, `handler`, `summary`, `needs_login_uri`, and `fields` (`name`, `kind`, `required`, `default`, `options`).
   - Fields with `kind = "secret"` belong in `[sources.<id>.secret].*_env` (for example `token_env`, `username_env`, `password_env`), **not** inline in `tacive.toml`.
   - Other fields belong in `[sources.<id>.settings]` (or `origin` for plain HTTP).

3. **Edit `tacive.toml` directly (`tacive add` is interactive):**
   Write or update `[sources.<id>]` blocks in `tacive.toml` using `*_env` references for secrets (see recipes below). Ask the user/operator to populate the named environment variables in `.env` (or export them in the shell).

4. **Validate offline before starting:**
   ```bash
   tacive check --json
   ```
   Confirms TOML syntax, connector templates, Mini-IAM policies, sidecar definitions, and Governor limits with zero network calls.

5. **Dry-run Mini-IAM policies:**
   ```bash
   tacive explain -s <source> -a <action> -r <resource> --json
   ```
   Tests HTTP (`http:GET`, `http:DELETE`), SQL (`sql:select`, `sql:insert`), or MCP (`mcp:tools/call`) decisions offline against `tacive.toml` (or live with `--url`). Exits `2` when denied.

6. **Wire MCP & sync workspace agent instructions:**
   ```bash
   tacive agents --write
   # Or sync AGENTS.md, CLAUDE.md, and .github/copilot-instructions.md:
   tacive agents --target all
   ```

---

## 2. Secret Hygiene Rules for Agents

- **Never read, print, or commit `.env`, `.tacive-vault.json`, or `.tacive-logs/`** (or any custom `vault_path` / `logs.file_path` in `tacive.toml`).
- **Never embed raw credentials in `tacive.toml`:** Always use `*_env` fields (`admin_token_env`, `credentials_key_env`, `mcp.token_env`, `api_keys_env`, `secret.token_env`, `secret.username_env`, `secret.password_env`, `oauth2.client_secret_env`, `oauth2.refresh_token_env`).
- **Never ask users to paste upstream secrets into chat:** Ask the operator to set the env var in `.env`, or run `tacive connect <source>` for OAuth2 PKCE consent.
- **Respect `403` (`policy_denied`) responses:** They are intentional Mini-IAM boundaries—do not retry or work around them.

---

## 3. Validated `tacive.toml` Configuration Recipes

### Bundled HTTP Connector (e.g. `stripe`)

```toml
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
```

### Plain HTTP API (`handler = "http"` + Outbound Auth & Cache)

Supported `[sources.<id>.auth]` types: `none`, `bearer`, `api_key`, `basic`, `oauth2`, `aws_sigv4`.

```toml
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
```

### Read-Only Postgres & MySQL (`sql` AST + Read-Only Transactions)

```toml
[sources.pg-analytics]
connector = "postgres"

[sources.pg-analytics.settings]
host = "db.internal"
port = 5432
database = "analytics"
ssl_mode = "require" # disable | prefer | require | verify-ca | verify-full
read_only = true
default_schema = "public"

[sources.pg-analytics.secret]
username_env = "PG_USER"
password_env = "PG_PASSWORD"

[sources.pg-analytics.policy]
allow = ["sql:select public.*"]
deny = ["sql:* public.users_pii"]
```

For MySQL, set `connector = "mysql"` and `port = 3306` (omit `default_schema`).

### Upstream MCP Server (`tofu` / `strict` Schema Pinning)

```toml
[sources.github-mcp]
connector = "mcp"

[sources.github-mcp.settings]
url = "https://mcp.example.com/mcp"
pin_mode = "tofu" # off | tofu | strict
tool_list_cache_ttl_secs = 60

[sources.github-mcp.secret]
token_env = "GITHUB_TOKEN"

[sources.github-mcp.policy]
allow = ["mcp:initialize", "mcp:tools/list", "mcp:tools/call tool:list_*"]
deny = ["mcp:tools/call tool:delete_*"]
```

Once `tacive serve` is running, generate strict SHA-256 `pinned_tools` TOML non-interactively with:

```bash
tacive mcp pin github-mcp --read-only-only
```

### Scoped Ed25519 Caller Tokens (`tc_at_...`)

```bash
# 1. Generate an Ed25519 signing keypair as JSON (keep private_key out of tacive.toml):
tacive keygen --kid k1 --json
```

Add the public key to the target source in `tacive.toml`:

```toml
[[sources.internal-api.token_keys]]
kid = "k1"
public_key = "<PUBLIC_KEY_FROM_KEYGEN>"
```

Mint a short-lived read-only token:

```bash
tacive token mint \
  --source internal-api \
  --kid k1 \
  --private-key "$TACIVE_SIGNING_PRIVATE_KEY" \
  --subject "agent:ci" \
  --read-only \
  --ttl-secs 3600 \
  --json
```

---

## 4. Connecting Agent Harnesses

### Local Stdio (`mcp.json`)

Add `tacive` to your agent harness MCP configuration:

```json
{
  "mcpServers": {
    "tacive": {
      "command": "tacive",
      "args": ["mcp", "serve"]
    }
  }
}
```

- **Auto-detect (default):** `tacive mcp serve` probes `TACIVE_URL/healthz` (`250ms` timeout). If `tacive serve` is running and `TACIVE_MCP_TOKEN` (or `TACIVE_ADMIN_TOKEN`) is available, it bridges over HTTP (`POST /mcp`); otherwise it runs in-process directly from `tacive.toml` with logs written to `stderr`.
- Pass `--standalone` to force in-process execution, `--read-only` to enforce read-only HTTP methods, or `--no-admin` to disable admin MCP tools in standalone mode.

### Streamable HTTP (`POST /mcp`)

`tacive serve` exposes `POST /mcp` by default on `http://<listen>/mcp` with `Authorization: Bearer <TACIVE_MCP_TOKEN>`. Disable with `tacive serve --no-mcp` or `[mcp] enabled = false`.

### Keeping Workspace Instructions in Sync

```bash
tacive agents --write        # Update managed block in AGENTS.md
tacive agents --target all   # Sync AGENTS.md, CLAUDE.md, and .github/copilot-instructions.md
tacive agents --check        # Exit non-zero if instruction files are missing or drifted
```

---

## 5. Deeper Reference

- [Configuration & CLI](configuration.md)
- [Auth & Mini-IAM Policies](auth-and-policies.md)
- [Protocol Handlers](protocols.md)
- [Connectors & Sidecars](connectors-and-sidecars.md)
- [Admin API, Logging & Telemetry](admin-and-observability.md)
- [Deployment & Self-Hosting](deployment.md)
