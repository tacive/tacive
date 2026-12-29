<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./assets/brand/tacive-tile.svg" />
    <source media="(prefers-color-scheme: light)" srcset="./assets/brand/tacive-tile-light.svg" />
    <img src="./assets/brand/tacive-tile.svg" alt="tacive" width="88" />
  </picture>

  <h1>tacive</h1>

  <p><strong>Give Claude, Cursor, and AI agents read-only access to databases, APIs, and MCP servers—without putting credentials in their context.</strong></p>

  <p>
    <a href="https://github.com/tacive/tacive/actions/workflows/ci.yml"><img src="https://github.com/tacive/tacive/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
    <a href="https://crates.io/crates/tacive"><img src="https://img.shields.io/crates/v/tacive.svg" alt="crates.io" /></a>
    <a href="./LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue.svg" alt="License: Apache-2.0" /></a>
    <a href="./Cargo.toml"><img src="https://img.shields.io/badge/rust-1.95%2B-orange.svg" alt="Rust 1.95+" /></a>
  </p>

  <p>
    <a href="#fast-start">Fast Start</a> ·
    <a href="#connecting-agents-via-mcp">MCP Setup</a> ·
    <a href="#workspace-crates">Crates</a> ·
    <a href="#documentation">Docs</a> ·
    <a href="./SECURITY.md">Security</a> ·
    <a href="./CONTRIBUTING.md">Contributing</a>
  </p>
</div>

`tacive` is a single-binary, Apache-2.0 Rust proxy and MCP gateway. Put `tacive` in front of PostgreSQL, MySQL, REST/GraphQL APIs, and upstream MCP servers so agents never see database passwords, API keys, or OAuth tokens—and writes, mutating CTEs, tool rug-pulls, and runaway loops are blocked before they touch your system.

## What it looks like

```text
# Agent tries to read orders and delete a record via one MCP endpoint:
  SELECT id, status FROM orders LIMIT 5   ->  200 OK · 14ms  (READ ONLY tx)
  WITH d AS (DELETE FROM orders) SELECT * ->  403 policy_denied · 0ms  (blocked pre-DB)
  GET /customers                          ->  200 OK · 18ms  (key injected at edge)
  DELETE /customers/cus_123               ->  403 policy_denied · 0ms  (never sent)
```

Drop one entry into your client's `mcp.json` (zero daemon required locally):

```json
{
  "mcpServers": {
    "tacive": { "command": "tacive", "args": ["mcp", "serve"] }
  }
}
```

## Why tacive?

- **Zero credential exposure, cloud-native custody:** Agents never see database passwords, API keys, or OAuth2 refresh tokens. Seal secrets in an AES-256-GCM Vault, resolve them on demand from `env:`, `file:`, `aws-secretsmanager:`, or `gcp-secretmanager:`, or sign outbound HTTPS calls directly with AWS IAM (EKS Pod Identity / IRSA / IMDSv2) or GCP Workload Identity—caller `Authorization` headers are always stripped.
- **Databases, warehouses & MCP with deterministic guardrails:** SQL AST inspection (`sqlparser`) + database `READ ONLY` transactions block writes and mutating CTEs before a connection is touched; Mini-IAM policies enforce per-route, per-table, and per-tool rules; MCP schema pinning (`tofu` / `strict`) blocks tool rug-pulls.
- **Every agent, zero vendor lock-in, zero phone-home:** One governed gateway for Claude Code (local CLI and self-hosted runners via built-in `claude-self-hosted` ES256 JWT verification), Cursor, ChatGPT, Codex, and internal apps. Self-hosted `tacive` runs 100% inside your VPC with zero external policy phone-home—ready for HIPAA, ZDR, and air-gapped networks.
- **Runaway-loop & rate-limit protection:** Per-source FIFO concurrency Governors with AIMD adaptive throttling and shared org capacity groups prevent agent loops from causing `429` storms or exhausting DB pools.
- **One interface for agents & apps:** Exposes all configured databases, APIs, and MCP servers through a single governed MCP server (`POST /mcp` or `tacive mcp serve` over stdio) and HTTP gateway, with rotating JSONL audit logs and a live `tacive top` terminal UI.

## Fast Start

### Install

Install `tacive` on macOS or Linux (see [tacive.com/cli](https://tacive.com/cli) for all commands and downloads):

```bash
curl -fsSL https://tacive.com/install.sh | sh
```

<details>
<summary><strong>Advanced: Install with Cargo or build from source</strong></summary>

```bash
# Fast prebuilt binary via cargo-binstall (from GitHub Releases)
cargo binstall tacive

# Or compile from crates.io (requires Rust 1.95 or newer)
cargo install tacive
```

</details>

### Initialize & Run

From an empty workspace (or `tacive/`):

```bash
# Run bare `tacive` on a TTY to open the interactive command palette, or:
# 1. Generate .env secrets (0600), validated tacive.toml (with rotating JSONL logs), and .gitignore entries
tacive init

# 2. Add any of 14+ bundled connectors (Stripe, OpenAI, Postgres, MCP, ...) with live search:
tacive add

# 3. Pick whichever single workflow fits:
tacive serve       # HTTP gateway + Streamable HTTP POST /mcp + `tacive top`
# OR, for zero-daemon local stdio MCP:
tacive mcp serve   # auto-attaches to `tacive serve` if running, else runs in-process
```

<details>
<summary><strong>Run from source with Cargo &amp; try the playground</strong></summary>

Run directly from `tacive/`:

```bash
# 1. List built-in + 14 embedded bundled connectors (openai, anthropic, stripe, github, slack, linear, shopify, ...)
cargo run -- connectors

# 2. Validate the example config (connectors, sources, sidecars, policies, limits)
cargo run -- check --config ./tacive.example.toml

# 3. Start the example runtime (loads echo.tacive.cloud playground + admin API on 127.0.0.1:8080)
cargo run -- serve --config ./tacive.example.toml
```

In a second terminal, try out the runtime:

```bash
# Liveness & authenticated admin health check
curl http://127.0.0.1:8080/healthz
curl -H "Authorization: Bearer dev-admin-token" http://127.0.0.1:8080/__admin/health

# Governed HTTP request + pre-Governor response cache (MISS then HIT with identical nonce)
curl -i http://127.0.0.1:8080/echo/get
curl -i http://127.0.0.1:8080/echo/cache/60
curl -i http://127.0.0.1:8080/echo/cache/60

# Mini-IAM policy blocks DELETE pre-Governor (returns 403 policy_denied)
curl -i -X DELETE http://127.0.0.1:8080/echo/delete

# Explain why a rule allows or denies a request
curl -X POST http://127.0.0.1:8080/__admin/sources/echo/policy/explain \
  -H "Authorization: Bearer dev-admin-token" \
  -H "Content-Type: application/json" \
  -d '{"action":"http:DELETE","resource":"/delete"}'

# Inspect live Governor stats & registered connectors
curl -H "Authorization: Bearer dev-admin-token" http://127.0.0.1:8080/__admin/sources/echo
curl -H "Authorization: Bearer dev-admin-token" http://127.0.0.1:8080/__admin/connectors
```

</details>

## Connecting Agents via MCP

`tacive` exposes one shared, capability-gated MCP server (`list_sources`, `get_source_policy`, `source_read_request`, `source_request`, `source_schema`, `source_count_rows`, `source_query`, `source_list_tools`, `source_call_read_tool`, `source_call_tool`, plus admin tools) via `POST /mcp` and `tacive mcp serve` with dynamic `tools/list` filtering:

- **Self-hosted / HTTP harnesses (default):** `tacive serve` exposes Streamable HTTP at `POST /mcp` by default (`https://tacive.yourdomain.com/mcp` with `Authorization: Bearer <token>`). Disable it anytime with `tacive serve --no-mcp` or `[mcp] enabled = false`.
- **Local stdio harnesses (`mcp.json`):** one command works either alongside `tacive serve` OR standalone with zero daemon:

```json
{
  "mcpServers": {
    "tacive": { "command": "tacive", "args": ["mcp", "serve"] }
  }
}
```

- **Auto-detect (default):** `tacive mcp serve` probes `TACIVE_URL/healthz` (`250ms` timeout). If `tacive serve` is running (locally or via `TACIVE_URL`), it bridges over HTTP using `TACIVE_MCP_TOKEN`/`TACIVE_ADMIN_TOKEN`; otherwise it runs in-process straight from `tacive.toml` (`StderrAccessLogSink` keeps `stdout` pure JSON-RPC). Pass `--url` to require HTTP or `--standalone` to force in-process.
- **Workspace agent instructions:** Run `tacive agents --write` (or `tacive agents --target all`) to generate or update a secret-safe `tacive` instruction block in `AGENTS.md`, `CLAUDE.md`, or `.github/copilot-instructions.md`, and `tacive agents --check` to verify it stays in sync with `tacive.toml`.

## Keys & Access Tokens

Generate signing keys and mint short-lived, source-scoped `tc_at_` tokens:

```bash
# Generate an Ed25519 signing pair (or pass --credentials-key for Vault AES-256-GCM)
cargo run -- keygen

# Mint a short-lived read-only token scoped to a source
cargo run -- token mint \
  --source echo \
  --private-key "<PRIVATE_KEY>" \
  --subject "agent:demo" \
  --read-only
```

## Workspace Crates

| Crate | Role | Highlights |
|---|---|---|
| [`crates/tacive`](crates/tacive) | CLI binary | `tacive cloud`, `tacive init`, `tacive serve`, `tacive status`, `tacive logs`, `tacive mcp serve`, `tacive top`, `tacive add`, `tacive connect`, `tacive explain`, `tacive mcp pin`, `tacive agents`, `tacive completions`, `tacive update`, `tacive check`, `tacive keygen`, `tacive token`, `tacive connectors` |
| [`crates/tacive-core`](crates/tacive-core) | Runtime & gateway | Non-bypassable Axum envelope (`Resolve` -> `AuthZ` -> `AccessLog`), Tokio `Governor` + AIMD adaptive concurrency, Mini-IAM policy engine, OIDC/Cloudflare Access auth providers, response cache, capacity groups, AES-256-GCM Vault + OAuth2 PKCE Connect, Live WebSocket metrics, and built-in `http`, `postgres`, `mysql`, `mcp`, and `sidecar` handlers |
| [`crates/tacive-sdk`](crates/tacive-sdk) | Public plugin traits | `Handler`, `RequestCtx`, `SlotGuard`, `Connector`, `HttpHooks`, `AuthVerifier`, `ResponseCache`, `CapacityCoordinator`, `LogBatchExporter` |

## Tests & Lean Builds

```bash
cargo clippy --offline --all-targets -- -D warnings
cargo test --offline

# Lean / custom feature builds (Postgres-only or pure-Rust HTTP + /mcp with zero OpenSSL):
cargo build -p tacive --no-default-features --features postgres
cargo build -p tacive --no-default-features
```

## Documentation

| Guide | Covers |
|---|---|
| [Agent Setup & Configuration](docs/agents.md) | Non-interactive CLI setup (`tacive init --yes`, `connectors --json`, `check --json`, `explain`), `tacive.toml` recipes, and MCP wiring for AI coding agents |
| [Configuration & CLI](docs/configuration.md) | `tacive.toml` options, routing modes, Governor/AIMD, capacity groups, Vault secrets, and CLI (`serve`, `check`, `keygen`, `token mint`, `connectors`) |
| [Auth & Mini-IAM Policies](docs/auth-and-policies.md) | Inbound auth (`tc_at_`, OIDC JWKS, Cloudflare Access), outbound HTTP auth (`basic`, `oauth2`, `aws_sigv4`, `api_key`), and policy evaluation |
| [Protocol Handlers](docs/protocols.md) | `http` (response cache, retries, SSE slot hold), `postgres` / `mysql` (SQL AST + read-only), and `mcp` (`tools/list` filtering + anti-rug-pull pinning) |
| [Connectors & Sidecars](docs/connectors-and-sidecars.md) | Declarative `.toml` templates, Rust `tacive-sdk` traits, and registered HTTP/Unix-socket sidecars (`http`, `sql`/JDBC, `mcp`) |
| [Admin API, Logging & Telemetry](docs/admin-and-observability.md) | `/healthz`, `/__admin/*` endpoints, rotating JSONL batch logging, and WebSocket live metrics |
| [Deployment & Self-Hosting](docs/deployment.md) | Reverse proxies (Caddy, NGINX, Tailscale), Docker builds, `systemd`, and `/__admin/*` isolation |

## Self-Hosted OSS vs. tacive Cloud

| | Self-Hosted `tacive` (Apache-2.0) | [tacive Cloud](https://tacive.com) |
|---|---|---|
| **Runtime & MCP** | Single Rust binary, local stdio or HTTP `/mcp` | Managed OAuth `https://tacive.com/mcp` for Claude, ChatGPT & Cursor |
| **Databases & Warehouses** | PostgreSQL & MySQL with SQL AST read-only guardrails | Plus 33+ JDBC presets (Snowflake, Databricks, BigQuery, Redshift, NetSuite, Oracle, SQL Server) |
| **Private VPC Access** | Run inside your network | Outbound-only Private Tunnels (`tacive cloud tunnel`) with zero open ports |
| **Connectors & OAuth** | 14 bundled connectors + bring-your-own OAuth | Plus managed one-click OAuth apps, Amazon SP-API & NetSuite TBA |
| **Team Governance** | TOML policies, Ed25519 `tc_at_` tokens, JSONL logs | Team groups, SSO, session timelines, instant revocation & dashboards |
| **Pricing** | Free forever (Apache-2.0) | Flat per-company pricing — no per-seat or per-agent-identity fees |

## License & Contributing

Licensed under the [Apache License, Version 2.0](LICENSE). See [CONTRIBUTING.md](CONTRIBUTING.md) for contribution guidelines and [SECURITY.md](SECURITY.md) for security reporting.
