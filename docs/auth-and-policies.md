# Auth & Mini-IAM Policies

`tacive` cleanly separates **Inbound Caller AuthZ** (who is calling the gateway), **Outbound Protocol Auth** (how `tacive` authenticates to your upstream), and **Mini-IAM Policies** (which operations that caller is permitted to perform).

---

## 1. Inbound Caller AuthZ

Evaluated in Layer 1 (`handle_envelope`) before any handler runs, and **before** any cached response is served:

1. **IP / CIDR Policy (`allowed_ips`, `blocked_ips`):** Checked first against the peer socket IP.
2. **Auth Mode Selection:**
   - **API Keys (`api_keys` / `api_keys_env`):** Constant-time verification via `x-tacive-key` or `Authorization: Bearer <key>`.
   - **Ed25519 Signed Tokens (`[[sources.<id>.token_keys]]`):** Verifies `tc_at_...` (or legacy `sv_at_...`) tokens signed with Ed25519, checking `src == source_id`, `iat`/`exp` (60s clock skew), read-only restriction (`ro: true`), `pri`/`via` selectors, inline `allow` rules, and `jti` revocation via the Governor.
   - **Pluggable Inbound Auth Providers (`[[sources.<id>.auth_providers]]`):** Validates third-party JWTs cleanly (e.g. `oidc-jwks`, `cloudflare-access`, `claude-self-hosted`):
     - `mode = "required"` (Zero-Trust Perimeter): JWT must validate **in addition to** API key / `tc_at_` / anonymous access, merging claims cleanly into `caller.claims`.
     - `mode = "alternative"` (Keyless Auth): Accepts a valid IdP JWT in place of an API key or `tc_at_` token.

### `oidc-jwks` Provider Settings

```toml
[[sources.api.auth_providers]]
provider = "oidc-jwks"
mode = "alternative"
settings = {
  jwks_url = "https://token.actions.githubusercontent.com/.well-known/jwks",
  issuer = "https://token.actions.githubusercontent.com",
  audience = "https://tacive.example.com",
  header = "authorization",        # Optional; defaults to Authorization: Bearer
  subject_claim = "sub",           # Claim mapped to caller.subject
  claim_prefix = "jwt.",           # Flattens claims into jwt.<name> for Mini-IAM `when` rules
  cache_ttl_secs = 300,            # Bounded 10..=3600s
  refresh_cooldown_secs = 10       # Prevents unknown-kid refresh storms against IdP
}
```

Rejects symmetric HMAC (`HS256`/`HS384`/`HS512`) and `alg = "none"` to prevent algorithm-confusion attacks, enforces `https://` for remote JWKS URLs (`http://` allowed only for loopback in local tests), and caps JWKS responses at `256 KiB`.

### `cloudflare-access` Official Preset

Automatically wires Cloudflare's `cf-access-jwt-assertion` header and `{team_domain}/cdn-cgi/access/certs` JWKS:

```toml
[[sources.internal-db.auth_providers]]
provider = "cloudflare-access"
mode = "required"
settings = { team_domain = "https://myteam.cloudflareaccess.com", audience = "<aud-tag>" }
```

### `claude-self-hosted` Official Preset

Cryptographically verifies `CLAUDE_CODE_SESSION_ACCESS_TOKEN` ES256 JWTs issued to Claude Code self-hosted environments against Anthropic's public JWKS (`https://api.anthropic.com/v1/code/.well-known/jwks.json`):

```toml
[[sources.prod-pg.auth_providers]]
provider = "claude-self-hosted"
mode = "alternative"
settings = {
  environment_id = "ccpool_01abc123",   # Required: single string or array of allowed environment IDs
  org_id = "org_01xyz",                 # Optional: verify `ccr:org_id`
  require_user_creator = true           # Optional: require `act.sub` to start with `user:` (rejects `agent:` channel sessions)
}
```

Verification enforces every check Anthropic specifies: requires the `sk-ant-cc-` prefix (rejecting `sk-ant-si-` Anthropic-hosted tokens and unprefixed JWTs), enforces `ES256` only, checks `iss == "ccr"`, verifies `aud` (and `ccr:pool_id`) against `environment_id` (refusing `anthropic-api`), verifies `ccr:role == "session_worker"`, maps `act.sub` to `caller.subject`, flattens all claims (`jwt.act.sub`, `jwt.act.email`, `jwt.ccr:session_id`, `jwt.ccr:pool_id`, `jwt.ccr:org_id`, `jwt.ccr:account_id`) into Mini-IAM `when` rules, and automatically records `ccr:session_id` under `attrs.session` in access logs.

> **Note:** To use session identity verification, register Claude Code self-hosted runners directly with Anthropic rather than behind Anthropic's Agent Proxy (which replaces the token with an opaque proxy-only token).

### Read-Only Caller Enforcement

When an Ed25519 token carries `ro = true` (or `tacive token mint --read-only`):
- **HTTP (`enforces_method_scopes = true`):** Only `GET`, `HEAD`, and `OPTIONS` are permitted (`403 read_only_violation` otherwise).
- **SQL (`postgres`, `mysql`, `sidecar mode=sql`):** Enforced inside each SQL handler via AST analysis (`SELECT`/`EXPLAIN` without mutating CTEs or locking clauses) plus DB transaction `READ ONLY`.
- **MCP (`mcp`, `sidecar mode=mcp`):** Enforced by `McpHandler` requiring `annotations.readOnlyHint == true` on `tools/call` and filtering `tools/list`.

---

## 2. Outbound HTTP Auth (`[sources.<id>.auth]`)

Caller `Authorization` headers are **always stripped** before leaving `tacive`. For plain `handler = "http"` sources or declarative `.toml` connector templates, pick how `tacive` authenticates to the upstream:

| Type | TOML Example | Credential Source |
|---|---|---|
| `none` | `{ type = "none" }` | None |
| `bearer` | `{ type = "bearer" }` (optional `header`, `prefix`) | Vault `token` (`Bearer ` prefix default on `Authorization`) |
| `api_key` | `{ type = "api_key", header = "x-api-key", prefix = "SSWS " }` or `{ type = "api_key", query_param = "api_key" }` | Vault `token` |
| `basic` | `{ type = "basic" }` | Vault `username`, `password` |
| `oauth2` | `{ type = "oauth2" }` (optional `header`, `prefix`) | Managed `[oauth2]` grant (single-flight refresh + `401` retry) |
| `aws_sigv4` | `{ type = "aws_sigv4", region = "us-east-1", service = "bedrock" }` (optional `unsigned_payload = true`, `use_ambient_identity = true`) | Vault `access_key_id`/`secret_access_key` (+ optional `session_token`), or host AWS IAM identity (EKS Pod Identity, IRSA, ECS task role, EC2 IMDSv2) when `use_ambient_identity = true` |
| `gcp_access_token` | `{ type = "gcp_access_token", scopes = ["https://www.googleapis.com/auth/bigquery.readonly"] }` (optional `header`, `prefix`) | Host GCP Workload Identity metadata server or `GOOGLE_APPLICATION_CREDENTIALS` service account |
| `gcp_id_token` | `{ type = "gcp_id_token", audience = "https://internal.run.app" }` (optional `audience`, `header`, `prefix`) | Host GCP Workload Identity OIDC ID token (for Cloud Run, IAP, or audience-verified services; defaults `audience` to target origin) |

`aws_sigv4` buffers request bodies (up to 10 MiB unless `unsigned_payload = true`), computes `x-amz-content-sha256`, `x-amz-date`, optional `x-amz-security-token`, and signs with `HMAC-SHA256` (`AWS4-HMAC-SHA256`). Ambient cloud identity modes (`use_ambient_identity = true`, `gcp_access_token`, `gcp_id_token`) require HTTPS upstreams, are enabled only from static operator-controlled `tacive.toml` (never via `/__admin/*` HTTP API mutations), and never expose instance metadata endpoints to caller traffic.

---

## 3. Mini-IAM Policy Engine (`[sources.<id>.policy]`)

Every protocol translates operations into a single shape: `{ action, resources, attrs }` and evaluates rules identically:

> **`Explicit Deny` > `Explicit Allow` > `Default Deny`**

And across grants:
1. Source baseline statements + additive `pri` grants (`group:*`, `user:*`).
2. Every limiting `via` grant (`token:*`, `connector:*`) must **also** allow the call.
3. Inline token `allow` rules (`claims.allow`) must **also** allow the call.

### Shorthands vs. Structured Statements

Compact `allow` / `deny` lines work for common rules:

```toml
[sources.api.policy]
allow = [
  "GET HEAD /v1/orders/**",
  "sql:select public.*",
  "mcp:tools/call tool:list_*"
]
deny = [
  "DELETE /**",
  "sql:* public.users_pii"
]
```

Full `[[sources.<id>.policy.statements]]` unlock attribute-level `when` conditions:

```toml
[[sources.github-mcp.policy.statements]]
id = "allow_issue_creation_public_repo"
effect = "allow"
actions = ["mcp:tools/call"]
resources = ["tool:create_issue"]

[sources.github-mcp.policy.statements.when]
"mcp.arg.repo" = { prefix = "my-org/" }
```

### Supported `when` Comparators

`eq`, `neq`, `in`, `prefix`, `glob`, `regex` (bounded NFA/DFA compilation limit), `lt`, `lte`, `gt`, `gte`, `cidr`, `exists`.

### Normalized Protocol Attributes

| Protocol | `action` Examples | `resources` Examples | Available `attrs` |
|---|---|---|---|
| **HTTP** | `http:GET`, `http:POST`, `http:*` | Normalized decoded path (`/v1/orders/42`) | `http.method`, `http.path`, `http.query.<k>`, `http.header.<k>`, `http.json.<field>` (when referenced by policy), `request.body_bytes` |
| **SQL** | `sql:select`, `sql:insert`, `sql:update`, `sql:delete`, `sql:*` | Qualified table (`public.orders`) for every referenced table | `sql.op`, `sql.dialect`, `sql.read_only` |
| **MCP** | `mcp:initialize`, `mcp:tools/list`, `mcp:tools/call`, `mcp:events/list`, `mcp:events/poll`, `mcp:events/stream`, `mcp:events/subscribe`, `mcp:events/unsubscribe` | `*`, `tool:<name>`, or `event:<name>` | `mcp.method`, `mcp.tool`, `mcp.event`, `mcp.webhook.url`, `mcp.webhook.host`, `mcp.arg.<field>` (deferred during `tools/list` / `events/list` discovery, enforced strictly on calls and subscriptions) |
| **Common** | — | — | `caller.subject`, `caller.key_label`, `caller.ip`, `caller.read_only`, plus flattened JWT claims (`jwt.*`) |

### Security Hardening in Policy Evaluation
- **HTTP Path Ambiguity Fail-Closed:** Encoded slashes (`%2f`), backslashes (`%5c`), NULs (`%00`), dot segments (`/..`), and matrix params (`/x;1/admin`) can never bypass `allow` prefixes or evade `deny` rules.
- **SQL Multi-Table & CTE Safety:** Every table in joins/subqueries is evaluated; CTE shadowing (`WITH users_pii AS (SELECT * FROM users_pii)`) cannot mask real schema tables.
- **Explaining Decisions:** Test any policy without touching an upstream via `tacive explain --source <id> --action http:DELETE --resource /delete` (offline against `tacive.toml` or live with `--url`) or `POST /__admin/sources/{id}/policy/explain` with `{ action, resources, attrs }`.
