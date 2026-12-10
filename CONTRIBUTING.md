# Contributing to `tacive`

Thanks for helping build `tacive`!

## Workspace Layout

| Crate | Purpose |
|---|---|
| [`crates/tacive-sdk`](crates/tacive-sdk) | Public plugin traits & types (`Handler`, `Connector`, `HttpHooks`, `AuthVerifier`, `ResponseCache`, `CapacityCoordinator`, `LogBatchExporter`) |
| [`crates/tacive-core`](crates/tacive-core) | Non-bypassable Tower/Axum envelope, Governor + AIMD, Vault, Mini-IAM policy engine, protocol handlers, and built-in `/mcp` server |
| [`crates/tacive`](crates/tacive) | CLI binary (`init`, `serve`, `top`, `add`, `connect`, `explain`, `mcp`, `check`, `keygen`, `token`, `connectors`) |
| [`crates/tacive-core/connectors/`](crates/tacive-core/connectors) | Bundled declarative `.toml` HTTP connector templates embedded into `ConnectorRegistry::with_official()` |

## Adding a Declarative `.toml` Connector

For standard HTTP/REST/GraphQL APIs, no Rust code is needed:

1. Create `crates/tacive-core/connectors/<slug>.toml` (see existing templates in [`crates/tacive-core/connectors/`](crates/tacive-core/connectors) and the schema in [docs/connectors-and-sidecars.md](docs/connectors-and-sidecars.md)).
2. Keep secrets in `[[fields]]` with `kind = "secret"` (standard names: `token`, `username`, `password`, `access_key_id`, `secret_access_key`) so `tacive add` maps them safely to `[sources.<id>.secret].*_env`.
3. Register the embedded template in `BUNDLED_TOML_CONNECTORS` in [`crates/tacive-core/src/connectors/mod.rs`](crates/tacive-core/src/connectors/mod.rs).
4. Run `cargo test -p tacive-core --lib bundled_connectors_toml_files_parse_and_validate` to confirm parsing, placeholder resolution, and registry registration.

## Required Checks Before Opening a PR

Run from `tacive/`:

```bash
# 1. Lint default + feature-minimal builds cleanly (0 warnings)
cargo clippy --all-targets -- -D warnings
cargo clippy -p tacive-core --all-targets --no-default-features -- -D warnings
cargo clippy -p tacive-core --all-targets --no-default-features --features postgres -- -D warnings
cargo clippy -p tacive-core --all-targets --no-default-features --features mysql -- -D warnings
cargo clippy -p tacive-core --all-targets --no-default-features --features mcp -- -D warnings
cargo clippy -p tacive-core --all-targets --no-default-features --features sidecar -- -D warnings
cargo clippy -p tacive --all-targets --no-default-features -- -D warnings

# 2. Run unit + integration tests
cargo test --workspace
cargo test -p tacive --no-default-features
```

### Live Postgres / MySQL E2E Tests (Optional Locally, Run in CI)

```bash
docker compose -f docker-compose.test.yml up -d --wait
TACIVE_TEST_PG_URL="postgres://postgres:postgres@127.0.0.1:55432/tacive_test" \
TACIVE_TEST_MYSQL_URL="mysql://root:mysql@127.0.0.1:33306/tacive_test" \
  cargo test -p tacive-core --test vertical_slice -- --ignored
docker compose -f docker-compose.test.yml down -v
```

## Contributor License Agreement

All external pull requests require signing our [Contributor License Agreement](CLA.md). You keep ownership of your copyright; the CLA simply grants the project and its maintainers the rights needed to distribute and sublicense contributions under Apache-2.0 and future releases.

On your first pull request, the CLA check will ask you to comment:

```text
I have read the CLA Document and I hereby sign the CLA
```
