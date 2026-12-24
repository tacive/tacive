<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../../assets/brand/tacive-tile.svg" />
    <source media="(prefers-color-scheme: light)" srcset="../../assets/brand/tacive-tile-light.svg" />
    <img src="https://raw.githubusercontent.com/tacive/tacive/main/assets/brand/tacive-tile-light.svg" alt="tacive" width="64" />
  </picture>

  <h1>tacive</h1>

  <p><strong>Connect AI agents securely and safely to databases, APIs, and internal tools.</strong></p>

  <p>
    <a href="https://crates.io/crates/tacive"><img src="https://img.shields.io/crates/v/tacive.svg" alt="crates.io" /></a>
    <a href="https://github.com/tacive/tacive/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue.svg" alt="License: Apache-2.0" /></a>
  </p>
</div>

`tacive` is the CLI and standalone runtime for the tacive governed source gateway. Put it in front of your Postgres/MySQL databases, REST/GraphQL APIs, and upstream MCP servers so agents never hold raw credentials or unrestricted network access.

## Install

```bash
# macOS & Linux (prebuilt binary + SHA-256 verification)
curl -fsSL https://tacive.com/install.sh | sh
```

Prebuilt binaries and `SHA256SUMS.txt` are also attached to each [GitHub Release](https://github.com/tacive/tacive/releases). See [tacive.com/cli](https://tacive.com/cli) for interactive demos and command docs. Upgrade anytime with `tacive update`.

<details>
<summary><strong>Advanced: Install with Cargo</strong></summary>

```bash
# Fast prebuilt binary via cargo-binstall (from GitHub Releases)
cargo binstall tacive

# Or compile from crates.io (requires Rust 1.95 or newer)
cargo install tacive
```

</details>

## Quick start

```bash
# Generate .env secrets (0600), a validated tacive.toml, and .gitignore entries
tacive init

# Add a bundled connector (Stripe, OpenAI, GitHub, Postgres, MCP, ...)
tacive add

# Run the HTTP gateway with Streamable HTTP MCP at POST /mcp
tacive serve

# Or run as a local stdio MCP server for agent harnesses
tacive mcp serve
```

Use it from any MCP client via `mcp.json`:

```json
{
  "mcpServers": {
    "tacive": { "command": "tacive", "args": ["mcp", "serve"] }
  }
}
```

## Commands

| Command | Purpose |
|---|---|
| `tacive cloud ...` | Operate tacive Cloud (`login`, `logout`, `status`, `sources`, `sessions`, `tunnels`, `budgets`, `api`, `tunnel`) |
| `tacive init` | Generate `.env` secrets, `tacive.toml`, and `.gitignore` entries |
| `tacive add` | Add a source from the bundled connector catalog |
| `tacive serve` | Run the governed HTTP gateway and `POST /mcp` |
| `tacive status` | Inspect live health and Governor snapshots for a running gateway |
| `tacive logs` | Query recent access logs from a running gateway |
| `tacive mcp serve` | Run a stdio MCP server (attaches to a running `tacive serve` or runs in-process) |
| `tacive top` | Live terminal UI for traffic, Governors, and logs |
| `tacive check` | Validate a config file |
| `tacive explain` | Explain why a policy allows or denies a request |
| `tacive agents` | Generate, sync, or check `AGENTS.md`, `CLAUDE.md`, and Copilot instructions |
| `tacive completions <shell>` | Generate shell completions for `bash`, `zsh`, `fish`, or `powershell` |
| `tacive update` | Self-update the `tacive` binary from GitHub Releases |
| `tacive connect` | Run an OAuth2 connect flow and seal tokens in the Vault |
| `tacive keygen` / `tacive token mint` | Generate signing keys and mint scoped `tc_at_` access tokens |
| `tacive connectors` | List built-in and bundled connectors |

## Cargo features

| Feature | Default | Description |
|---|---|---|
| `tui` | yes | `tacive top` terminal UI |
| `postgres` | yes | Native Postgres handler |
| `mysql` | yes | Native MySQL handler |
| `mcp` | yes | Upstream MCP handler |
| `sidecar` | yes | HTTP / Unix-socket sidecar handler |

Lean pure-Rust build (HTTP + `/mcp`, no OpenSSL):

```bash
cargo install tacive --no-default-features
```

## Documentation

- [Agent Setup & Configuration](https://github.com/tacive/tacive/blob/main/docs/agents.md)
- [Configuration & CLI](https://github.com/tacive/tacive/blob/main/docs/configuration.md)
- [Auth & Mini-IAM Policies](https://github.com/tacive/tacive/blob/main/docs/auth-and-policies.md)
- [Protocol Handlers](https://github.com/tacive/tacive/blob/main/docs/protocols.md)
- [Connectors & Sidecars](https://github.com/tacive/tacive/blob/main/docs/connectors-and-sidecars.md)
- [Admin API, Logging & Telemetry](https://github.com/tacive/tacive/blob/main/docs/admin-and-observability.md)
- [Deployment & Self-Hosting](https://github.com/tacive/tacive/blob/main/docs/deployment.md)
- MCP Registry: mcp-name: com.tacive/tacive

## Related crates

- [`tacive-core`](https://crates.io/crates/tacive-core): embeddable runtime, Governor, policy engine, and handlers
- [`tacive-sdk`](https://crates.io/crates/tacive-sdk): plugin traits for custom handlers and connectors

## License

Apache-2.0. See [LICENSE](https://github.com/tacive/tacive/blob/main/LICENSE).
