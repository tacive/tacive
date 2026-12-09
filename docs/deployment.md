# Deployment & Self-Hosting Guide

`tacive` ships as a single static/dynamic Rust binary with no external database or runtime dependencies required for OSS operation.

---

## 1. Network & Security Checklist

1. **Bind `127.0.0.1:8080` behind TLS:** Let Caddy, NGINX, or Cloudflare Tunnel terminate public TLS in front of `tacive`.
2. **Block `/__admin/*` externally:** Unless you explicitly manage sources remotely with a strong `TACIVE_ADMIN_TOKEN`, block `/__admin/*` at the reverse proxy and call `/__admin/*` or `tacive top` over localhost / Tailscale / SSH tunnel.
   - If `admin_token` and `admin_token_env` are omitted from `tacive.toml`, all `/__admin/*` routes return `404` automatically.
3. **Keep `public_base_url` explicit behind proxies:** Set `public_base_url = "https://gateway.example.com"` in `tacive.toml` so `/credentials/connect/*` OAuth callback URLs match your public origin.
4. **Back up your Vault key:** Persist `vault_path = "/var/lib/tacive/vault.json"` and `TACIVE_CREDENTIALS_KEY` together — without `TACIVE_CREDENTIALS_KEY`, sealed OAuth refresh tokens cannot be decrypted.
5. **Persist rotating logs on disk:** Set `[logs] file_path = "/var/lib/tacive/logs/access.jsonl"` (`stdout = true`, `0600` file mode) so `/__admin/logs/recent`, `search_source_logs`, and `tacive top` keep history across restarts.

---

## 2. Docker

Build and run using the included [Dockerfile](../Dockerfile):

```bash
# Default full build
docker build -t tacive:local .

# Lean pure-Rust HTTP + /mcp build (no OpenSSL, Postgres, MySQL, or TUI)
docker build -t tacive:slim --build-arg CARGO_FLAGS="--no-default-features --features mcp" .

# Run with persistent state & config
docker run -d \
  --name tacive \
  -p 127.0.0.1:8080:8080 \
  --env-file .env \
  -v "$PWD/tacive.toml:/etc/tacive/tacive.toml:ro" \
  -v tacive-data:/var/lib/tacive \
  tacive:local
```

`/healthz` returns `200 {"ok":true}` for container and load-balancer healthchecks without exposing version info.

---

## 3. Reverse Proxy Examples

### Caddy (Auto TLS + Blocked `/__admin/*`)

```caddyfile
gateway.example.com {
	handle /__admin/* {
		respond 404
	}
	reverse_proxy 127.0.0.1:8080
}
```

### NGINX (TLS + SSE / MCP Streaming Safe)

```nginx
server {
    listen 443 ssl http2;
    server_name gateway.example.com;

    location ^~ /__admin/ {
        return 404;
    }

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_buffering off;       # Preserve SSE / MCP & HTTP streaming
        proxy_read_timeout 390s;   # Above tacive default 380s slot lease
    }
}
```

### Private Admin Access Over Tailscale

Keep `tacive` bound to `127.0.0.1:8080`, expose public paths through your ingress blocking `/__admin/*`, and reach `tacive top` or `tacive explain --url` privately over Tailscale:

```bash
tailscale serve --bg --https=8443 http://127.0.0.1:8080
```

---

## 4. Hardened `systemd` Unit (Linux)

```ini
[Unit]
Description=tacive governed source runtime
After=network-online.target
Wants=network-online.target

[Service]
User=tacive
Group=tacive
WorkingDirectory=/var/lib/tacive
EnvironmentFile=/etc/tacive/tacive.env
ExecStart=/usr/local/bin/tacive serve --config /etc/tacive/tacive.toml
Restart=on-failure
RestartSec=2s
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/lib/tacive

[Install]
WantedBy=multi-user.target
```
