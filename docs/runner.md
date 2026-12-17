# `tacive cloud runner` — Private VPC & Host Runner

`tacive cloud runner` connects your private network (VPC databases, internal HTTP APIs, internal MCP servers, or co-located local model servers such as Ollama/vLLM) to `tacive-cloud` using a single outbound TLS connection (`wss://runners.tacive.cloud/v1/connect`).

No inbound firewall ports, public database IPs, or bastion tunnels are required. All caller authentication, group access, Mini-IAM policies, SQL AST inspection, MCP tool pinning, concurrency limits, and audit logs remain enforced in `tacive-cloud`.

## Quick Start (Docker or CLI)

```bash
docker run -d --name tacive-runner \
  --restart unless-stopped \
  -e TACIVE_RUNNER_TOKEN=trn_live_... \
  ghcr.io/tacive/runner
```

Or run the CLI binary directly:

```bash
TACIVE_RUNNER_TOKEN=trn_live_... tacive cloud runner
```

## Local Blast-Radius Guardrails

Runner guardrails are configured on your host/container and cannot be weakened from the cloud dashboard:

| Flag / Env Var | Default | Purpose |
|---|---|---|
| `--token` / `TACIVE_RUNNER_TOKEN` | Required | Token (`trn_live_...`) created in **Settings → Runners**. |
| `--url` / `TACIVE_CLOUD_URL` | `wss://runners.tacive.cloud/v1/connect` | Control-plane tunnel URL. |
| `--replica-id` / `TACIVE_REPLICA_ID` | `<hostname>-<hex>` | Replica identifier shown in live status & logs. |
| `--allow-hosts` / `TACIVE_ALLOW_HOSTS` | Empty (all non-metadata) | Comma-separated host/port allowlist (`prod.internal:5432,*.svc.cluster.local,127.0.0.1:11434`). |
| `--allow-cidrs` / `TACIVE_ALLOW_CIDRS` | Empty | Comma-separated CIDR allowlist (`10.0.0.0/8,172.16.0.0/12`). |
| `--allow-loopback` / `TACIVE_ALLOW_LOOPBACK` | `false` | Allow loopback targets (`127.0.0.1`, `::1`, `localhost`). Or allow a single port via `--allow-hosts 127.0.0.1:11434`. |
| `--read-only` / `TACIVE_READ_ONLY` | `false` | Hard read-only ceiling enforced locally regardless of cloud source settings. |
| `--ca-cert-file` / `TACIVE_CA_CERT_FILE` | None | PEM CA certificate bundle trusted for internal HTTPS/MCP targets. |
| `--capabilities` / `TACIVE_CAPABILITIES` | `postgres,mysql,http,mcp` | Enabled handlers advertised to `tacive-cloud`. |
| `--max-in-flight` / `TACIVE_MAX_IN_FLIGHT` | `64` | Maximum concurrent requests per replica. |

Cloud metadata addresses (`169.254.0.0/16`, `fe80::/10`, `fd00:ec2::254`, `metadata.google.internal`) are **always blocked** regardless of allowlist configuration.

## Zero-Custody Secret References

When a source is attached to a private runner, secret fields may store `env:VAR_NAME` or `file:/path/to/secret`. Those references are resolved strictly inside your runner process and never leave your network.
