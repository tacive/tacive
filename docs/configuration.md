# Configuration & CLI Reference

`tacive` configures sources, sidecars, shared capacity groups, policies, and Vault secrets from a single TOML file (`tacive.toml`), and also supports live hot-reloading over the `/__admin/*` HTTP API.

---

## 1. CLI Commands

Run from `tacive/` (or using the compiled `tacive` binary directly). All commands automatically load `.env` from the workspace/config directory before reading env vars without overwriting variables already exported in your shell:

| Command | Purpose |
|---|---|
| `tacive` (no args on a TTY) | Launch the searchable arrow-key command palette (auto-orders `init` first when no `tacive.toml` exists). |
| `tacive init [--dir .] [--listen 127.0.0.1:8080] [--no-playground] [--force] [-y/--yes]` | Interactive workspace setup on TTYs (or instant defaults with `-y`): generate `.env` secrets (`0600`), validated `tacive.toml` (with `[logs]`), `.gitignore`, and optionally launch `tacive add`. |
| `tacive serve [--config tacive.toml] [--listen 127.0.0.1:8080] [--no-mcp]` | Validate config (offering one-key `init` on a TTY when `tacive.toml` is missing), start HTTP gateway + `/mcp`, and flush logs on shutdown. |
| `tacive top [--url http://127.0.0.1:8080] [--source *]` | Launch the live terminal dashboard (`ratatui`) streaming Governor stats, `/live` WS access logs, JSON inspection, and 1-key `preflight`/cache purge. |
| `tacive status [--url http://127.0.0.1:8080] [--json]` | Print live health and per-source Governor snapshots from `/__admin/health` and `/__admin/sources/*`. |
| `tacive logs [--source <id>] [--status 4xx] [--limit 50] [--json]` | Query recent access logs from `/__admin/logs/recent`. |
| `tacive cloud <login\|logout\|status\|sources\|sessions\|tunnels\|budgets\|api\|tunnel>` | Operate `tacive-cloud` via the Control API (`/api/v1/*`) or run an outbound Private Tunnel. |
| `tacive completions <bash\|zsh\|fish\|powershell>` | Print shell completion scripts to stdout. |
| `tacive add [--config tacive.toml] [--print-only]` | Interactive searchable arrow-key wizard on TTYs (with piped/line fallback) walking through plain HTTP + auth or any connector's dynamic `FormField` prompts and writing validated TOML. |
| `tacive connect [<source>] [--url ...]` | Pick a source interactively (or pass `<source>`) to trigger `/connect/start` and launch OAuth2 PKCE consent. |
| `tacive explain [--source <id>] [--action <act>] [--resource <res>]` | Interactive protocol-aware policy dry-run when flags are omitted on a TTY, or one-shot offline/live (`--url`) evaluation (exits `2` on DENY). |
| `tacive mcp serve [--url ...] [--token ...] [--standalone]` | Run tacive's native MCP server over stdio (auto-attaches to `POST /mcp` when `TACIVE_URL/healthz` responds, or runs in-process from `--config` automatically). |
| `tacive mcp pin [<source>] [--read-only-only]` | Probe a live MCP source via `preflight`, choose tools interactively with an inline multi-select checklist, and print `pin_mode = "strict"` `pinned_tools` TOML. |
| `tacive check [--config tacive.toml] [--json]` | Validate TOML syntax, connectors, policies, sidecars, and limits without binding a socket. |
| `tacive agents [--config tacive.toml] [--write] [--target agents\|claude\|copilot\|all] [--out PATH] [--print] [--check]` | Generate, sync, or verify a secret-safe managed instruction block in `AGENTS.md`, `CLAUDE.md`, or `.github/copilot-instructions.md` tailored to `tacive.toml`. |
| `tacive update [--check] [--version <vX.Y.Z>] [--force] [--json]` | Self-update the `tacive` binary from verified GitHub Releases (`SHA256SUMS.txt`). |
| `tacive keygen [--credentials-key] [--kid k1] [--json]` | Interactive Ed25519 vs AES-256-GCM key generator when called with no flags on a TTY, or one-shot CLI generation. |
| `tacive token mint [--source <ID>] [--private-key <B64URL>] [flags]` | Guided interactive token minting (source picker + masked key input + lifetime selector) when flags are omitted on a TTY, or one-shot CLI signing. |
| `tacive connectors [--dir ./connectors] [-i/--interactive] [--json]` | Print all built-in + 14 embedded connectors, or pass `-i` to browse details interactively and launch `tacive add`. |

### Build Features (`--no-default-features`)

Default builds include all protocols (`postgres`, `mysql`, `mcp`, `sidecar`) and the TUI (`tui`). To trim dependencies (or drop OpenSSL for pure-Rust static builds):

- Postgres-only headless binary: `cargo build -p tacive --no-default-features --features postgres`
- Pure-Rust HTTP + native `/mcp` only (zero OpenSSL, zero TUI): `cargo build -p tacive --no-default-features`
- Choose individual features: `tui`, `postgres`, `mysql`, `mcp`, `sidecar`, `full` (`tacive-core` adds internal `sql`).

---

## 2. Top-Level `tacive.toml` Keys

| Key | Default | Description |
|---|---|---|
| `listen` | `"127.0.0.1:8080"` | Host and TCP port to bind. Overridable via `--listen`. |
| `connectors_dir` | `None` | Directory scanned for declarative `*.toml` connector templates. Missing directory is ignored cleanly. |
| `admin_token` / `admin_token_env` | `None` | Bearer token required for `/__admin/*`. If unset, admin endpoints return `404`. Always prefer `admin_token_env` in production. |
| `credentials_key` / `credentials_key_env` | `None` | 32-byte Base64 AES-256-GCM master key for sealing Vault secrets at rest. If omitted, an ephemeral in-memory key is generated at startup. |
| `vault_path` | `None` | Path to encrypted `FileVaultStore` JSON file (`0600` permissions on Unix). Omit for in-memory Vault. |
| `public_base_url` | `None` | Public origin (e.g. `https://app.tacive.com`) used when computing OAuth Connect callback URLs. |

```toml
listen = "127.0.0.1:8080"
connectors_dir = "./connectors"
admin_token_env = "TACIVE_ADMIN_TOKEN"
credentials_key_env = "TACIVE_CREDENTIALS_KEY"
vault_path = "./.tacive-vault.json"
```

---

## 3. Request Routing (`[resolver]`)

Controls how inbound caller requests map to a `source_id`:

| Mode | Example Request | Target `source_id` & Downstream Path |
|---|---|---|
| `mode = "path"` (default) | `GET http://127.0.0.1:8080/stripe-prod/v1/charges` | Source `stripe-prod`, path `/v1/charges` |
| `mode = "subdomain"` + `suffix = "tacive.cloud"` | `GET https://stripe-prod.tacive.cloud/v1/charges` | Source `stripe-prod`, path `/v1/charges` |

```toml
[resolver]
mode = "path"
# Or:
# mode = "subdomain"
# suffix = "tacive.cloud"
```

Note: `/healthz`, `/mcp`, `/__admin/*`, and `/credentials/connect/*` are routed at the gateway level regardless of resolver mode.

### Native MCP Server (`[mcp]`)

Controls authentication and source scoping for `POST /mcp` (community builds default to token auth; Cloud builds replace `AppState.mcp_auth` with OAuth 2.1):

```toml
[mcp]
enabled = true
token_env = "TACIVE_MCP_TOKEN"   # Optional scoped agent token
allow_admin_token = true         # Admin token unlocks governor_stats, recent_logs, policy_explain, preflight
read_only = false                # Restrict `token` / `token_env` callers to GET/HEAD/OPTIONS
allowed_sources = []             # Empty = all sources; non-empty = restrict visible sources for `token_env`
max_response_bytes = 4194304     # Default 4 MiB MCP response cap (1024..=16777216; overridable per source via settings.max_response_bytes)
```

---

## 4. Access Log Batcher & Persistence (`[logs]`)

```toml
[logs]
channel_capacity = 8192                 # Bounded MPSC buffer (drops under saturation without blocking traffic)
max_batch_size = 100                    # Flush batch immediately at N records
flush_interval_ms = 1000                # Periodic flush interval (>= 10 ms)
file_path = "./.tacive-logs/access.jsonl" # Optional size-rotating JSONL file store (0600 on Unix)
stdout = true                           # Mirror JSONL lines to stdout (default: true)
max_file_bytes = 10485760               # Rotate active file above this byte size (>= 1024; default 10 MiB)
max_files = 5                           # Retained files including active access.jsonl (1..=50)
```

When `file_path` is set, access logs persist across restarts and are automatically searchable from `tacive top`, `GET /__admin/logs/recent`, and the MCP `search_source_logs` tool. See [Admin & Observability](admin-and-observability.md) for the exact JSONL record schema and pluggable `LogBatchExporter` details.

---

## 5. Shared Org Capacity Groups (`[capacity_groups.<id>]`)

Share a hard concurrency cap across multiple sources while protecting critical sources with guaranteed `floor` seats and distributing remaining `float` capacity FIFO:

```toml
[capacity_groups.org-default]
max_concurrent = 50       # Total org-wide ceiling across all member sources
max_queue_depth = 200     # FIFO wait queue cap when float pool is saturated
queue_timeout_ms = 30000

[sources.checkout.capacity]
group = "org-default"
floor = 5                 # Guaranteed seats reserved exclusively for checkout
```

Validation rejects any group configuration or hot-update where `sum(floors) > max_concurrent`.

---

## 6. Source Blocks (`[sources.<id>]`)

Every source requires either `connector = "<slug>"` or `handler = "http" | "postgres" | "mysql" | "mcp" | "sidecar"`.

### Common Source Keys

| Key | Description |
|---|---|
| `connector` | Slug of a built-in Rust connector (`postgres`, `mysql`, `mcp`, `sidecar`) or bundled/declarative `.toml` connector (`stripe`, `github`, `openai`, `anthropic`, `slack`, `linear`, `notion`, `hubspot`, `shopify`, `twilio`, `discord`, `jira`, `cloudflare`, `resend`). |
| `handler` | Explicit handler kind (`http`, `postgres`, `mysql`, `mcp`, `sidecar`) when not using a connector. |
| `origin` | Upstream HTTP base URL (required for plain `handler = "http"`; optional override when using a connector). |
| `auth` | Outbound [`HttpOutboundAuth`](auth-and-policies.md) configuration for plain `handler = "http"` sources (`{ type = "bearer" }`, `{ type = "basic" }`, `{ type = "api_key", ... }`, `{ type = "oauth2", ... }`, `{ type = "aws_sigv4", ... }`, `{ type = "gcp_access_token", ... }`, `{ type = "gcp_id_token", ... }`). |
| `retry_max` | Max `429` retry attempts (`0..=3`, backed off up to `1s`/`2s` with upstream `Retry-After` honored). |
| `allow_anonymous` | Boolean (`false` default). When `false`, callers must satisfy API keys, `tc_at_` tokens, or a configured `auth_providers` entry. |
| `api_keys` / `api_keys_env` | Accepted static caller keys (literal list or comma-separated env var), checked in constant time via `x-tacive-key` or `Authorization: Bearer`. |
| `allowed_ips` / `blocked_ips` | CIDR allow/block lists (IPv4 and IPv6). Blocks override allows. |
| `settings` | Handler- or connector-specific configuration table (`postgres`, `mysql`, `mcp`, `sidecar`, plus `max_response_bytes` for HTTP/MCP response caps). |

### Governor & Adaptive AIMD (`[sources.<id>.limits]`)

```toml
[sources.api.limits]
max_concurrent = 20       # Hard ceiling (default: 5)
max_queue_depth = 100     # FIFO wait queue bound (default: 100; 0 fails fast with 429)
queue_timeout_ms = 30000  # Queue wait timeout -> 504 gateway_timeout (default: 30000)
lease_ms = 380000         # Slot lease deadline (default: 380000, min: 1000)
rpm_mode = "header"       # "fixed" (default) | "header" (accepts RateHint from HttpHooks/Sidecar)
max_rpm = 60
rpm_burst = 10

[sources.api.limits.adaptive]
min_concurrent = 2
start_concurrent = 5      # Optional slow-start initial concurrency (doubles up to max_concurrent)
decrease_factor = 0.7     # Multiplicative backoff on 429 bursts (strictly 0 < x < 1)
control_interval_ms = 1000
increase_after = 10       # Consecutive healthy completions required to step up
increase_step = 1
headroom = 0.9            # Safe ceiling margin above throttled point (0 < x <= 1)
probe_after = 50          # Healthy completions before gently probing past learned ceiling
```

### Pre-Governor Response Cache (`[sources.<id>.cache]`)

Only caches HTTP `GET`/`HEAD` responses when enabled:

```toml
[sources.catalog.cache]
enabled = true        # Default: true (caller opt-in still controlled cleanly via headers/TTL)
max_ttl_secs = 60     # Ceiling clamped globally to 300s; set enabled = false or max_ttl_secs = 0 to disable
```

### Vault Secrets & Cloud Secret References (`[sources.<id>.secret]` & `[sources.<id>.oauth2]`)

All credential fields support literal values, `*_env` environment variable lookups at startup, or dynamic **secret references** resolved on demand inside self-hosted `tacive serve`:

| Reference Syntax | Source & Rotation Behavior |
|---|---|
| `env:<VAR_NAME>` | Process environment variable (blocks reserved `TACIVE_*` names). |
| `file:/path/to/secret` | Regular non-symlink file read on each access (hot-rotates with Kubernetes Secret volume updates without restart). |
| `aws-secretsmanager:<arn-or-name>[#<json-key>]` | AWS Secrets Manager fetched with host AWS IAM identity (EKS Pod Identity, IRSA, ECS task role, EC2 IMDSv2); cached 5 minutes. |
| `gcp-secretmanager:projects/<project>/secrets/<secret>/versions/<version>[#<json-key>]` | Google Cloud Secret Manager fetched with host GCP Workload Identity or `GOOGLE_APPLICATION_CREDENTIALS`; cached 5 minutes. |

| Block | Supported Fields |
|---|---|
| `[sources.<id>.secret]` | `token` / `token_env`, `username` / `username_env`, `password` / `password_env`, `access_key_id` / `access_key_id_env`, `secret_access_key` / `secret_access_key_env`, `session_token` / `session_token_env`, `private_key` / `private_key_env`, `passphrase` / `passphrase_env` |
| `[sources.<id>.oauth2]` | `token_url`, `grant_type`, `scope`, `expires_at_sec`, `extra_params`, `client_id` / `client_id_env`, `client_secret` / `client_secret_env`, `refresh_token` / `refresh_token_env`, `access_token` / `access_token_env` |

Secrets seeded into Vault are sealed immediately with AES-256-GCM before traffic starts. Host and cloud secret references (`env:`, `file:`, `aws-secretsmanager:`, `gcp-secretmanager:`) are permitted only in static `tacive.toml` (rejected on dynamic `/__admin/*` HTTP API mutations).

---

## Next

- [Auth & Mini-IAM Policies](auth-and-policies.md)
- [Protocols (HTTP, Postgres, MySQL, MCP)](protocols.md)
- [Connectors & Sidecars](connectors-and-sidecars.md)
