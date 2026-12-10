<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../../assets/brand/tacive-outlet-spark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="../../assets/brand/tacive-outlet-spark-light.svg" />
    <img src="https://raw.githubusercontent.com/tacive/tacive/main/assets/brand/tacive-outlet-spark-light.svg" alt="tacive-sdk" width="72" />
  </picture>

  <h1>tacive-sdk</h1>

  <p>
    <a href="https://crates.io/crates/tacive-sdk"><img src="https://img.shields.io/crates/v/tacive-sdk.svg" alt="crates.io" /></a>
    <a href="https://docs.rs/tacive-sdk"><img src="https://img.shields.io/docsrs/tacive-sdk" alt="docs.rs" /></a>
    <a href="https://github.com/tacive/tacive/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue.svg" alt="License: Apache-2.0" /></a>
  </p>
</div>

Public plugin traits and types for extending [tacive](https://github.com/tacive/tacive), a governed source gateway and MCP server for AI agents.

Depend on this crate to write custom protocol handlers, source connectors, auth providers, caches, or log exporters. It is deliberately small and stable: it contains the interfaces only, with no runtime.

```toml
[dependencies]
tacive-sdk = "0.1"
```

Requires Rust 1.95 or newer.

## Extension points

| Trait | Implement it to... |
|---|---|
| `Handler` | Serve a new protocol behind the tacive envelope (receives a `RequestCtx` with caller identity, policy checks, and a Governor `SlotGuard`) |
| `Connector` | Add a source type: manifest, form fields, origin resolution, OAuth connect, and HTTP/DB hooks |
| `HttpHooks` | Customize outbound HTTP (request signing, retries, rate-limit feedback via `RateHint`) |
| `AuthVerifier` | Plug in an inbound caller auth provider |
| `ResponseCache` | Provide a response cache backend |
| `CapacityCoordinator` | Coordinate shared capacity across Governors |
| `LogBatchExporter` | Ship batched access logs to an external sink |

See [docs.rs/tacive-sdk](https://docs.rs/tacive-sdk) for the full API, and the [Connectors & Sidecars guide](https://github.com/tacive/tacive/blob/main/docs/connectors-and-sidecars.md) for worked examples.

## Related crates

- [`tacive`](https://crates.io/crates/tacive): CLI and standalone runtime
- [`tacive-core`](https://crates.io/crates/tacive-core): embeddable runtime and built-in handlers

## License

Apache-2.0. See [LICENSE](https://github.com/tacive/tacive/blob/main/LICENSE).
