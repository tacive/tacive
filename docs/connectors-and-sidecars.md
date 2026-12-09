# Extensibility: `.toml` Templates, `tacive-sdk`, & Sidecars

`tacive` provides three extension tiers depending on whether you want a zero-code SaaS preset, custom Rust hooks/traits, or an external polyglot process.

---

## 1. Bundled & Declarative `.toml` Templates (80% HTTP Path)

`tacive` embeds **14 bundled declarative `.toml` connectors** directly into the binary (`ConnectorRegistry::with_official()`) so `tacive add`, `tacive connectors`, and `tacive check` work zero-config without needing external files on disk:

- `anthropic`, `cloudflare`, `discord`, `github`, `hubspot`, `jira`, `linear`, `notion`, `openai`, `resend`, `shopify`, `slack`, `stripe`, `twilio`

Drop additional or custom override `*.toml` files into `connectors_dir` (e.g. `./connectors/custom.toml`) — `tacive` loads them at startup with zero Rust code and lets local `.toml` files override bundled slugs:

```toml
slug = "hubspot"
name = "HubSpot CRM API"
brand = "HubSpot"
origin = "https://api.hubapi.com" # Supports `{placeholder}` inputs, e.g. `https://{shop}.myshopify.com`
auth_method = "oauth2"            # none | bearer_static (alias bearer) | api_key | basic | oauth2 | aws_sigv4
# auth_header = "authorization"
# auth_prefix = "Bearer "
# auth_query_param = "api_key"    # Alternative placement for `api_key`
# aws_region = "{region}"         # Required for `aws_sigv4`
# aws_service = "bedrock"         # Required for `aws_sigv4`
# aws_unsigned_payload = false
retry_max = 3

[default_headers]
accept = "application/json"

# Optional OAuth Connect specification (enables /__admin/sources/{id}/connect/start)
[oauth]
authorize_url = "https://app.hubspot.com/oauth/authorize"
token_url = "https://api.hubspot.com/oauth/v1/token"
scopes = "crm.objects.contacts.read"
pkce = true

[[fields]]
name = "region"
label = "Region"
kind = "text"
required = false
```

`DeclarativeConnector` compiles down to `HttpHandler` + `HttpAuthHooks` cleanly.

---

## 2. Rust Crates (`tacive-sdk`)

For vendor quirks that don't fit declarative config (such as 23-marketplace Store routing, custom HMAC headers, or non-standard OAuth parameters like Amazon SP-API), depend on `tacive-sdk`:

| Trait | Register With | Purpose |
|---|---|---|
| `Connector` | `ConnectorRegistry::register` | Resolve user inputs -> origins, `OAuthConnectSpec`, `HttpHooks`, `DbHooks`. |
| `Handler` | Source handler | Add a custom protocol engine using `RequestCtx` (`admit`, `secret`, `oauth2_token`, `check_policy`, `evaluate_policy`, `cache_get`/`put`, `log_attr`) and `control_action`. |
| `HttpHooks` | `ResolvedSource::http_hooks` | Inject dynamic auth/signatures (`before_send`) and map vendor rate headers into `RateHint` (`classify_response`). |
| `AuthVerifier` | `AuthProviderRegistry::register` | Custom inbound auth schemes (`oidc-jwks`, Tailscale, etc.). |
| `ResponseCache` | `AppState::response_cache` | Swap in Redis/shared response cache. |
| `CapacityCoordinator` | `AppState::capacity` | Distributed org-wide `floor` + `float` capacity coordinator. |
| `LogBatchExporter` | `BatchingLogSink::spawn` | Stream batched `AccessLogEntry` records to Postgres, ClickHouse, S3, or OTLP. |

---

## 3. Polyglot & JDBC Sidecars (`[sidecars.<name>]`)

Run isolated external processes (JVM `jdbc-dialer` with customer `.jar` drivers, Python `fastmcp`, Node/Go internal SDKs) over **HTTP** or **Unix Domain Sockets** without bringing untrusted binaries into `tacive`'s memory space.

**SSRF-Safe Operator Registration:** Sidecar endpoints and secrets live in `tacive.toml` (or `SidecarRegistry`), never in tenant-supplied source configs. Sources reference a sidecar strictly by name (`settings.sidecar = "jdbc"`).

```toml
[sidecars.jdbc]
url = "http://127.0.0.1:18082"      # Or socket = "/run/tacive/jdbc.sock" (mutually exclusive)
mode = "sql"                        # http | sql | mcp
sql_dialect = "postgres"            # generic | postgres | mysql (used when mode = "sql")
token_env = "JDBC_DIALER_TOKEN"     # Sent in `auth_header` (default: X-Tacive-Sidecar-Token)
request_timeout_ms = 30000
max_body_bytes = 4194304

[sources.oracle-analytics]
connector = "sidecar"

[sources.oracle-analytics.settings]
sidecar = "jdbc"
read_only = true
default_schema = "analytics"
config = { jdbcUrl = "jdbc:oracle:thin:@db.internal:1521/ORCL" }
```

### How Each Sidecar Mode Works
- **`mode = "http"` (Polyglot HTTP plugins):** `tacive` enforces `http:*` / `http.json.*` Mini-IAM pre-Governor, strips caller `Authorization`, injects `X-Tacive-Sidecar-Token`, `X-Tacive-Source-Id`, `X-Tacive-Read-Only`, `X-Tacive-Deadline-Ms`, optional `X-Tacive-Caller-Subject`, and optional Vault token (`X-Tacive-Secret-Token`). Responses support full streaming (`SlotGuard` held until EOF).
- **`mode = "sql"` (JDBC / custom DB drivers):** `tacive` runs [`sql_policy.rs`](../crates/tacive-core/src/handlers/sql_policy.rs) AST + read-only + Mini-IAM checks **before** calling the sidecar (`POST /query`, `POST /structure`, `POST /cancel`, `POST /preflight`), enforces caller-scoped cancel ownership, and wraps Vault credentials into the RPC payload.
- **`mode = "mcp"` (Custom Python/TS/Go MCP servers):** Delegates directly through [`McpHandler`](../crates/tacive-core/src/handlers/mcp.rs) over the sidecar's HTTP/UDS client with `X-Tacive-Sidecar-Token`, inheriting `tools/list` filtering, `mcp.arg.*` policy rules, `readOnlyHint`, and anti-rug-pull pinning automatically.

### Sidecar Discovery & Feedback Contract

| Direction | Endpoint / Headers | Behavior |
|---|---|---|
| **Sidecar manifest** | `GET /_tacive/manifest` (no source secrets) | Exposed via `GET /__admin/sidecars/{name}/manifest` so operators/UI can inspect supported actions. |
| **Source admin actions** | `POST /_tacive/actions/{action}` (or `/preflight` in `sql` mode) | Triggered via `POST /__admin/sources/{id}/actions/{action}`; receives `{ sourceId, config, secret, payload }`. Action slugs are validated (`[a-zA-Z0-9_-]{1,64}`). |
| **AIMD & log feedback** | `X-Tacive-Throttled: 1`, `X-Tacive-Rate-Limit-Rpm`, `X-Tacive-Rate-Remaining`, `X-Tacive-Rate-Reset-Ms`, `X-Tacive-Log-Attrs` (`<= 4 KiB`, `<= 16` keys JSON object) | Parsed by `tacive` into `ReleaseOutcome` + `attrs.sidecarAttrs` access log field, then **stripped** before returning headers to callers. |
