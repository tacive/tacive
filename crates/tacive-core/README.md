<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../../assets/brand/tacive-outlet-spark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="../../assets/brand/tacive-outlet-spark-light.svg" />
    <img src="https://raw.githubusercontent.com/tacive/tacive/main/assets/brand/tacive-outlet-spark-light.svg" alt="tacive-core" width="72" />
  </picture>

  <h1>tacive-core</h1>

  <p>
    <a href="https://crates.io/crates/tacive-core"><img src="https://img.shields.io/crates/v/tacive-core.svg" alt="crates.io" /></a>
    <a href="https://docs.rs/tacive-core"><img src="https://img.shields.io/docsrs/tacive-core" alt="docs.rs" /></a>
    <a href="https://github.com/tacive/tacive/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue.svg" alt="License: Apache-2.0" /></a>
  </p>
</div>

The embeddable runtime behind [tacive](https://github.com/tacive/tacive), a governed source gateway and MCP server that lets AI agents reach databases, APIs, and internal tools without holding raw credentials.

Most users want the [`tacive`](https://crates.io/crates/tacive) CLI. Use this crate to embed the runtime in your own Rust service or to build on its handlers directly.

## What's inside

- **Non-bypassable envelope:** Axum/Tower pipeline (`Resolve` → `AuthZ` → `AccessLog`) wrapped around every source.
- **Governor:** per-source FIFO concurrency limits, rate limiting, and AIMD adaptive throttling, plus shared capacity groups.
- **Mini-IAM policy engine:** per-route, per-table, and per-tool allow/deny rules with condition matching and `explain`.
- **Auth:** Ed25519 `tc_at_` access tokens, OIDC JWKS, and Cloudflare Access providers.
- **Vault:** AES-256-GCM sealed secrets, OAuth2 PKCE connect flows, and single-flight token refresh.
- **Built-in handlers:** `http` (response cache, retries, SSE), `postgres` and `mysql` (SQL AST inspection plus `READ ONLY` transactions), `mcp` (tool filtering and schema pinning), and `sidecar` (HTTP / Unix socket).
- **Bundled connectors:** 14 declarative `.toml` templates (Stripe, GitHub, OpenAI, Anthropic, Slack, Linear, Shopify, and more) compiled into `ConnectorRegistry::with_official()`.
- **Observability:** rotating JSONL access logs and WebSocket live metrics.

## Cargo features

| Feature | Default | Description |
|---|---|---|
| `postgres` | yes | Native Postgres handler (`tokio-postgres`, OpenSSL) |
| `mysql` | yes | Native MySQL handler (`mysql_async`, native TLS) |
| `mcp` | yes | Upstream MCP handler |
| `sidecar` | yes | HTTP / Unix-socket sidecar handler (`sql` + `mcp` modes) |
| `full` | no | All of the above |

For a pure-Rust build without OpenSSL:

```toml
tacive-core = { version = "0.1", default-features = false, features = ["mcp"] }
```

Requires Rust 1.95 or newer.

## Documentation

- API reference: [docs.rs/tacive-core](https://docs.rs/tacive-core)
- [Configuration](https://github.com/tacive/tacive/blob/main/docs/configuration.md)
- [Auth & Mini-IAM Policies](https://github.com/tacive/tacive/blob/main/docs/auth-and-policies.md)
- [Protocol Handlers](https://github.com/tacive/tacive/blob/main/docs/protocols.md)
- [Connectors & Sidecars](https://github.com/tacive/tacive/blob/main/docs/connectors-and-sidecars.md)

## Related crates

- [`tacive`](https://crates.io/crates/tacive): CLI and standalone runtime
- [`tacive-sdk`](https://crates.io/crates/tacive-sdk): plugin traits for custom handlers and connectors

## License

Apache-2.0. See [LICENSE](https://github.com/tacive/tacive/blob/main/LICENSE).
