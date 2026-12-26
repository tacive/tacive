# Protocol Handlers (`http`, `postgres`, `mysql`, `mcp`)

Every protocol handler implements `tacive_sdk::Handler` behind the same Layer 1 envelope (`Resolve` -> `AuthZ` -> `AccessLog`) and in-process Governor.

---

## 1. HTTP (`handler = "http"`)

Proxies REST, GraphQL, SSE, and binary HTTP traffic with zero credential leakage:

- **Header Hygiene:** Hop-by-hop headers, `Host`, `Content-Length`, caller `Authorization`, and internal `x-tacive-*` headers are stripped before sending upstream.
- **No Open Redirects:** Outbound `reqwest::Client` enforces `redirect::Policy::none()` so `3xx` responses return directly to callers instead of leaking Vault credentials to redirect targets.
- **Admission Control Headers:**
  - `x-tacive-no-queue: 1` (or `true`) — fail fast with `429` + `Retry-After` if no Governor slot is available.
  - `x-tacive-queue-timeout-ms: <ms>` — override per-request queue wait timeout.
- **Governor Response Headers:** `x-tacive-queued-ms`, `x-tacive-remaining-slots`.
- **Pre-Governor Response Cache:**
  - Opt-in on `GET` / `HEAD` requests via caller header `x-tacive-cache-ttl: <secs>` (clamped to `[1, min(source.cache.max_ttl_secs, 300)]`).
  - Vetoed by `Range`, `If-None-Match`, `If-Modified-Since`, `If-Match`, `If-Unmodified-Since`, `If-Range`, `Cache-Control: no-store|no-cache|max-age=0`, `Pragma: no-cache`, or upstream `Set-Cookie`, `Vary`, `Content-Range`, non-2xx status, `206 Partial Content`, `Cache-Control: private|no-store|no-cache`, or bodies exceeding `2 MiB`.
  - Default `MemoryResponseCache` is bounded at `1,024` entries and `64 MiB` total LRU memory, keyed per caller identity without embedding secrets. Cache `HIT` skips Governor and CapacityGroup acquisition completely and returns `x-tacive-cache: HIT` + `x-tacive-cache-age`.
- **Streaming Slot Hold & Retries:** Streaming responses (such as SSE) hold their `SlotGuard` via `guard.attach_to_body` until EOF or client disconnect. Buffered `429` responses retry up to `retry_max` (`0..=3`) honoring `Retry-After` / connector `RateHint`.

---

## 2. PostgreSQL & MySQL (`connector = "postgres"` / `"mysql"`)

Native pooled database handlers (`tokio-postgres` + `deadpool-postgres` + `postgres-openssl`, and `mysql_async` + `native-tls`) exposing identical HTTP endpoints:

| Route | Purpose |
|---|---|
| `POST /{source}/query` (or `POST /{source}/`) | Run parameterized SQL (`{ "sql": "...", "params": [...] }`, optional `max_rows`, `row_format`: `"objects" | "arrays"`, `query_id`, or `queries` batch up to 16). |
| `GET /{source}/structure` | Introspect schemas, tables, and columns (`information_schema`). |
| `POST /{source}/cancel` | Cancel an active query by `{ "query_id": "..." }` (caller-scoped ownership check; `403` across callers, `409` on duplicate active `query_id`). |
| `POST /__admin/sources/{id}/actions/preflight` | Admin connectivity probe returning server version/database/user without exposing Vault passwords. |

### SQL AST Policy & Read-Only Safety ([`sql_policy.rs`](../crates/tacive-core/src/handlers/sql_policy.rs))

Before acquiring a Governor slot or touching a pooled connection:
1. Parses SQL with `sqlparser` in the source's dialect (`PostgreSqlDialect` / `MySqlDialect`).
2. Rejects empty SQL (`400`) and multi-statement payloads (`400 multi_statement_not_allowed`). Unparseable SQL fails closed.
3. Detects all write/side-effect queries — including data-modifying CTEs (`WITH x AS (DELETE ...) SELECT ...`), `SELECT ... INTO`, `EXPLAIN ANALYZE`, and locking clauses (`FOR UPDATE` / `FOR SHARE`) — returning `403 read_only_violation` when caller `ro = true` or `settings.read_only = true`.
4. Extracts every referenced table across joins/subqueries (walking CTEs sequentially so CTE aliasing like `WITH users_pii AS (SELECT * FROM users_pii)` cannot mask the underlying table) and evaluates Mini-IAM rules (`action = "sql:<op>"`, `resources = ["<schema>.<table>"]`).
5. **Driver-level defense in depth:** Read-only queries execute inside `BEGIN READ ONLY` + `SET LOCAL statement_timeout` (Postgres) or `SET TRANSACTION READ ONLY` + `SET SESSION MAX_EXECUTION_TIME` (MySQL).

### TLS Modes (`ssl_mode`)

`disable`, `prefer`, `require` (TLS without CA hostname verify), `verify-ca` (requires custom `ca_cert_pem`), `verify-full` (default — strict CA + hostname/IP match), with optional custom `ca_cert_pem`. Under `verify-full` without a custom `ca_cert_pem`, AWS RDS endpoints (`*.rds.amazonaws.com`, `*.rds.amazonaws.com.cn`, `*.rds.amazonaws.eu`) automatically trust the bundled official AWS RDS global CA certificates alongside system root CAs.

---

## 3. MCP (`connector = "mcp"`)

Proxies **Streamable HTTP** (`POST /` or `/mcp` JSON-RPC 2.0, `GET /` SSE notifications, `DELETE /` session teardown) alongside convenience REST endpoints (`GET /tools`, `POST /tools/call`):

- **Batch Rejection:** Rejects JSON-RPC array batches (`400 invalid_request`) so one HTTP request cannot bypass per-tool Mini-IAM or Governor slots.
- **Pre-Governor Tool Policy:** Evaluates `allowed_tools`, `pin_mode == "strict"`, `caller.read_only` (`annotations.readOnlyHint == true` required), and Mini-IAM (`action = "mcp:tools/call"`, `resources = ["tool:<name>"]`, flattened `mcp.arg.<field>`) before acquiring a Governor slot.
- **Silent Filtered Discovery & Caching:** `tools/list` caches raw verified upstream tools per `caller.subject` (default TTL `60s`, clamped `0..=300s`, bypassable via `GET /tools?refresh=1` or `Cache-Control: no-cache`). On every cache hit or miss, tools denied by policy or `read_only` are filtered out via `ctx.evaluate_policy(..., Some("mcp.arg."))` — preserving `mcp.arg.*`-guarded callable tools while keeping false deny noise out of access logs.
- **Anti-Rug-Pull Schema Pinning (`pin_mode`: `tofu` [default] | `strict` | `off`):** Canonicalizes `{ name, description, inputSchema, annotations? }` (sorted JSON keys) and computes SHA-256 digests (`fingerprint_tool`). Mid-session mutations or duplicate tool names fail with `409 tool_schema_mismatch`. Cold `tools/call` triggers discovery before running so schema/readOnly checks cannot be skipped.
- **SSE Slot Holding & Preflight:** Streaming `text/event-stream` `tools/call` and `GET /` notification responses attach `SlotGuard` until completion/disconnect. `POST /__admin/sources/{id}/actions/preflight` probes `initialize` (with fallback/probing via MCP `2026-07-28` `server/discover`) + `tools/list` and returns tool fingerprints. When the upstream advertises `io.modelcontextprotocol/events`, preflight also probes `events/list` and returns `supports_events`, `event_count`, and `events`.
- **MCP Events (`io.modelcontextprotocol/events`):**
  - Config options: `allowed_events` (optional allowlist) and `allow_event_webhooks` (default `true`).
  - Validates and forwards MCP `2026-07-28` routing headers (`Mcp-Method`, `Mcp-Name` including `=?base64?...?=` sentinel encoding, `Mcp-Param-*`, and `MCP-Protocol-Version` consistency against `params._meta["io.modelcontextprotocol/protocolVersion"]`).
  - `events/list` silently filters events and strips disallowed delivery modes (`webhook` is stripped for read-only callers or when `allow_event_webhooks = false`).
  - `events/poll` and `events/stream` validate/forward `Mcp-Name` and `Mcp-Method`, enforce `mcp:events/poll` / `mcp:events/stream` on `event:<name>` (plus flattened `mcp.arg.*`) before acquiring a Governor slot, and hold the slot (with `X-Accel-Buffering: no`) for the lifetime of active SSE `events/stream` responses.
  - `events/subscribe` and `events/unsubscribe` require writable callers; `events/subscribe` requires `delivery.mode = "webhook"`, validates Standard Webhooks `delivery.secret` (`whsec_` + 24..=64 bytes) and outbound callback URLs (`validate_secure_outbound_url`), and enforces `mcp:events/subscribe` / `mcp:events/unsubscribe` with `mcp.event`, `mcp.webhook.url`, and `mcp.webhook.host` attributes.

---

## 4. `tacive` Native MCP Server (`POST /mcp` & `tacive mcp serve`)

In addition to proxying upstream MCP servers (`/{source}/`), `tacive` exposes its own governed MCP server so coding agents can interact with all configured sources from a single endpoint:

- **Streamable HTTP (`POST /mcp`):** Always active inside `tacive serve` (`GET /mcp` -> `405`, `DELETE /mcp` -> `204`), letting local or self-hosted VM deployments connect HTTP-capable harnesses directly.
- **Local Stdio (`tacive mcp serve`):**
  - **Auto-detect (default):** probes `TACIVE_URL/healthz` (`250ms` timeout). When a running `tacive serve` daemon responds and `TACIVE_MCP_TOKEN`/`TACIVE_ADMIN_TOKEN` is set, bridges over HTTP (`POST /mcp`); otherwise runs in-process directly from `tacive.toml` (redirecting access logs to `stderr` so `stdout` stays pure JSON-RPC).
  - Pass `--url <url>` to require remote HTTP bridging, or `--standalone` to force in-process execution.
- **Auth Split (Community vs. Cloud):**
  - Community OSS uses [`TokenMcpAuthVerifier`](../crates/tacive-core/src/mcp_server.rs): accepts `[mcp].token` / `TACIVE_MCP_TOKEN` (data tools), `TACIVE_ADMIN_TOKEN` (unlocks `get_source_usage`, `search_source_logs`, `explain_source_policy`, `preflight_source`, `connect_source`), or signed `tc_at_` caller tokens (automatically restricted to the token's `src` and `ro` claims).
  - Hosted Cloud installs an OAuth 2.1 implementation of the [`McpAuthVerifier`](../crates/tacive-core/src/mcp_server.rs) trait on `AppState.mcp_auth`, emitting RFC 9728 `WWW-Authenticate: Bearer resource_metadata="..."` challenges.
- **Dynamic Capability-Gated Tool Surface & Non-Bypassable Execution:** `tools/list` dynamically adapts to visible source kinds (`list_sources`, `get_source_policy`, `source_read_request`, `source_request`, `source_schema`, `source_count_rows`, `source_query`, `source_list_tools`, `source_call_read_tool`, `source_call_tool`) and routes every call through `envelope::dispatch_to_source`, preserving credential hygiene, Mini-IAM, AIMD concurrency limits, response caching, Vault secrets, and access logs (`attrs.via = "mcp"`).
