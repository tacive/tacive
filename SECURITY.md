# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| `0.1.x` | Yes |

## Reporting a Vulnerability

Please report security vulnerabilities **privately** rather than opening a public GitHub issue:

1. Open a private **GitHub Security Advisory** in this repository (`Security` -> `Report a vulnerability`), or
2. Email **security@tacive.com** with a minimal reproduction, affected version, and impact summary.

We aim to acknowledge reports within **48 hours** and coordinate a fix before public disclosure.

## Security Boundaries in Scope

`tacive` sits directly in front of API credentials, OAuth2 tokens, MCP servers, and SQL databases. Issues violating any of the following invariants are treated as high-priority security bugs:

- **Caller Credential Hygiene:** Inbound `Authorization` and `x-tacive-key` headers must never leak upstream.
- **No Auto-Redirects / SSRF Prevention:** Outbound HTTP clients must not automatically follow `3xx` redirects, and sidecar registration remains strictly operator-controlled.
- **Vault Encryption & File Modes:** Secrets sealed at rest via AES-256-GCM with AAD binding (`FileVaultStore`, `0600` permissions on Unix) and redacted from error responses, logs, and `/__admin/*` reads.
- **Caller AuthZ & Token Revocation:** Constant-time API key comparison, Ed25519 `tc_at_` signature/expiry/read-only verification, and immediate `jti` revocation.
- **Fail-Closed SQL AST & Anti-Rug-Pull MCP Policy:** Unparseable SQL queries and mutating/locking/multi-statement queries under `read_only = true` must fail closed (`403`), and `mcp` tool schema mutations under strict pinning must reject with `409`.

## Production Operator Checklist

1. Store secrets in environment variables (`admin_token_env`, `credentials_key_env`, `[sources.<id>.secret].*_env`) rather than inline in `tacive.toml`.
2. Block `/__admin/*` on your public reverse proxy (Caddy/NGINX/Cloudflare) or leave `admin_token` unset when remote hot-reload is not needed — see [docs/deployment.md](docs/deployment.md).
3. Back up `TACIVE_CREDENTIALS_KEY` alongside `vault_path` (and keep `.env`, `.tacive-vault.json`, and `.tacive-logs/` `0600` and gitignored).
4. Set an explicit `public_base_url` when enabling `/credentials/connect/*` behind a reverse proxy.
