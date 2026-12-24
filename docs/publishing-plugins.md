# Publishing tacive to Official Harness Directories & Registries

This guide covers publishing the official **tacive** connector, plugin bundle, and MCP Registry entry across all major AI harnesses:

1. **Official MCP Registry** (`registry.modelcontextprotocol.io` — feeds VS Code / GitHub Copilot, Kiro, and community directories)
2. **Anthropic / Claude** (Connectors Directory + Claude Plugin Directory for claude.ai, Claude Desktop, Cowork, and Claude Code)
3. **OpenAI ChatGPT & Codex** (Universal Plugin Directory)
4. **Google Antigravity** (Plugin Marketplace across Antigravity App, CLI `agy`, Mobile, IDE extensions, and Remote Agents)
5. **Grok Build (formerly Cursor) & Grok Bot** (Grok Plugin Marketplace)
6. **Gemini CLI Extension Gallery** (`geminicli.com/extensions/`, auto-indexed for Enterprise / Code Assist users)

## Repository Layout

All public manifests and bundled skills live in `tacive/tacive`:

```text
tacive/
├── server.json                         # Official MCP Registry manifest (com.tacive/tacive)
├── gemini-extension.json               # Gemini CLI Extension Gallery manifest
├── .claude-plugin/marketplace.json     # Claude Code direct marketplace catalog
├── .cursor-plugin/marketplace.json     # Grok Build (Cursor) marketplace catalog
├── .agents/plugins/marketplace.json    # OpenAI / Codex repo marketplace catalog
├── scripts/
│   ├── validate-plugins.py             # Cross-harness manifest, contrast, PNG, and schema validator
│   └── package-openai-plugin.sh        # Deterministic ZIP packager for OpenAI submission
├── plugins/tacive/                     # Clean Claude Directory + Claude Code bundle (synced with plugins/universal)
│   ├── .claude-plugin/plugin.json      # Claude Plugin Directory + Claude Code manifest
│   ├── .claude-plugin/icon.png         # 512×512 PNG (auto-discovered by Claude; sole image in folder)
│   ├── .mcp.json                       # Claude remote MCP declaration
│   ├── README.md                       # Listing description & data handling disclosure
│   ├── LICENSE                         # Apache-2.0
│   └── skills/                         # Identical copies of tacive-sources, tacive-work, tacive-setup
└── plugins/universal/                  # OpenAI (ChatGPT/Codex), Google Antigravity, and Grok Build/Bot bundle
    ├── plugin.json                     # Portable Agent Plugins v1.0.0 manifest + extensions.com.openai
    ├── mcp.json                        # Remote MCP config (OpenAI OAuth DCR injected in ZIP by packager)
    ├── .antigravity-plugin/plugin.json # Google Antigravity Marketplace manifest
    ├── mcp_config.json                 # Google Antigravity MCP config (RFC 7591 OAuth DCR)
    ├── .cursor-plugin/plugin.json      # Grok Build (Cursor) & Grok Bot manifest
    ├── README.md                       # Listing description & data handling disclosure
    ├── LICENSE                         # Apache-2.0
    ├── assets/logo.png                 # 512×512 square PNG
    ├── rules/tacive-context.md         # Shared rule (Antigravity + Grok Build/Cursor)
    └── skills/
        ├── tacive-sources/             # Governed SQL, HTTP, file storage, and upstream MCP workflow
        ├── tacive-work/                # Issues, project memories, activity reporting, and handoffs
        └── tacive-setup/               # Post-install onboarding & source readiness check
```

Run validation and build the OpenAI ZIP locally anytime:

```bash
python3 scripts/validate-plugins.py
bash scripts/package-openai-plugin.sh
# Outputs: dist/tacive-openai-plugin-v1.0.0.zip
```

---

## 0. Production Prerequisites (`tacive-cloud`)

Before submitting to OpenAI or the Official MCP Registry, deploy the latest `tacive-cloud` changes so these verification endpoints are live on `https://tacive.com`:

- `GET https://tacive.com/.well-known/openai-apps-challenge` — configured via `OPENAI_APPS_CHALLENGE=<token>`
- `GET https://tacive.com/.well-known/mcp-registry-auth` — configured via `MCP_REGISTRY_AUTH=<proof>`
- `POST https://tacive.com/mcp` — negotiates MCP protocol versions `2025-11-25`, `2025-06-18`, and `2025-03-26`, emits `title` + full `annotations` (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`) on every tool, and enforces OAuth 2.1 with RFC 8414, RFC 9728, DCR (`/oauth/register`), and CIMD.

Create a **dedicated reviewer demo account** on `tacive.com` (no MFA, magic link, or private-network requirement) inside a seeded demo organization containing:
- One read-only PostgreSQL demo source (e.g., `demo-orders-db`)
- One HTTPBin Playground API source (`httpbin-playground`) with default read-only policy (`GET` allowed, `DELETE` denied)
- One tacive Work project with a sample ready issue and project memory

---

## 1. Official MCP Registry (`registry.modelcontextprotocol.io`)

The Official MCP Registry indexes `com.tacive/tacive` and feeds downstream catalogs including VS Code / GitHub Copilot and community MCP registries.

### Publish `com.tacive/tacive` (Remote Streamable HTTP — ready immediately)

1. Install [`mcp-publisher`](https://github.com/modelcontextprotocol/registry/releases):
   ```bash
   brew install mcp-publisher
   # Or download the latest release binary from github.com/modelcontextprotocol/registry/releases
   ```
2. Generate an Ed25519 signing keypair for domain verification:
   ```bash
   openssl genpkey -algorithm Ed25519 -out mcp-registry-key.pem
   PUB_B64=$(openssl pkey -in mcp-registry-key.pem -pubout -outform DER | tail -c 32 | base64 | tr -d '\n')
   echo "v=MCPv1; k=ed25519; p=${PUB_B64}"
   ```
3. Verify `tacive.com` ownership using **either** HTTP or DNS:
   - **HTTP (recommended):** Set `MCP_REGISTRY_AUTH="v=MCPv1; k=ed25519; p=${PUB_B64}"` on `tacive.com` (confirm `curl -i https://tacive.com/.well-known/mcp-registry-auth` returns `200 OK` without redirects), then run:
     ```bash
     PRIV_HEX=$(openssl pkey -in mcp-registry-key.pem -outform DER | tail -c 32 | xxd -p -c 64)
     mcp-publisher login http --domain tacive.com --private-key "$PRIV_HEX"
     ```
   - **DNS:** Add a `TXT` record on the apex `tacive.com` with value `v=MCPv1; k=ed25519; p=${PUB_B64}` and run `mcp-publisher login dns --domain tacive.com --private-key "$PRIV_HEX"`.
4. Validate and publish from the `tacive/tacive` repo root:
   ```bash
   mcp-publisher validate
   mcp-publisher publish
   ```
5. Confirm listing:
   ```bash
   curl -s "https://registry.modelcontextprotocol.io/v0.1/servers?search=com.tacive" | jq .
   ```

### Automatic updates on every release (`v0.2.3+`)

`.github/workflows/release.yml` automatically runs `publish-mcp-registry` right after `publish-crates` on every non-prerelease `v*` tag:

- Waits for crates.io to serve `crates/tacive/README.md` with the visible `mcp-name: com.tacive/tacive` token.
- Stamps the release version and the OSS `cargo` package (`tacive mcp serve`) alongside the Cloud remote (`https://tacive.com/mcp`) into `server.json`.
- Verifies the `mcp-publisher` archive SHA-256 checksum, authenticates via `MCP_REGISTRY_PRIVATE_KEY` (paired with `MCP_REGISTRY_AUTH` on `tacive.com`), and publishes the new version automatically.

Keep `MCP_REGISTRY_AUTH` configured on `tacive.com` so the automated release job continues to authenticate cleanly.

---

## 2. Anthropic / Claude Directory (`claude.ai/directory/manage`)

Anthropic recommends submitting **both** the remote MCP server (as an **MCP connector**) and the plugin folder (as a **Plugin bundle**) so they pair cleanly across claude.ai, Claude Desktop, Cowork, and Claude Code.

### A. Submit the MCP Connector

1. Open [claude.ai/directory/manage](https://claude.ai/directory/manage) → **Submit new** → **MCP connector**.
2. **Connection:** `https://tacive.com/mcp`
3. **Tools:** Verify all synced tools show green titles and read-only / destructive annotations.
4. **Listing details:**
   - **Name:** `tacive`
   - **Slug:** `tacive` (permanent once published)
   - **One-liner (≤200 chars):** `Give Claude governed access to databases, APIs, file storage, and MCP servers without putting credentials in context.`
   - **Description (≤2,000 chars):** Use the overview from `plugins/tacive/README.md`.
   - **Categories:** `Developer Tools`, `Data & Analytics`, `Productivity`
   - **Documentation URL:** `https://tacive.com/docs/agents`
   - **Privacy Policy URL:** `https://tacive.com/privacy`
   - **Support Contact:** `support@tacive.com` (or `https://tacive.com/contact`)
   - **Icon:** `plugins/tacive/.claude-plugin/icon.png` (512×512 PNG)
   - **Note on MCP App UI (`show_work_board`):** Because `tacive` exposes the interactive Work Board MCP App resource, prepare 3–5 PNG screenshots (≥1000px wide, cropped to the app card) if prompted by the MCP App carousel step.
5. **Authentication:** Required · OAuth 2.0 (DCR / CIMD supported out of the box; no pre-shared client secret required unless you opt into Anthropic-held credentials).
6. **Test & Launch + Compliance:** Confirm you tested the connector in Claude, complete the 7 policy acknowledgements, and submit.

### B. Submit the Plugin Bundle

1. Optional local CLI validation (requires Claude Code v2.1.305+):
   ```bash
   claude plugin validate ./plugins/tacive --profile directory --strict
   ```
2. Open [claude.ai/directory/manage](https://claude.ai/directory/manage) → **Submit new** → **Plugin bundle**.
3. **Source:**
   - **Repository:** `tacive/tacive` (must be public before publishing)
   - **Plugin path:** `plugins/tacive`
   - **Branch:** `main`
4. Click **Validate**, complete **Data handling** and **Compliance**, enable the **GitHub push webhook**, and click **Submit for review**.

### C. Immediate Claude Code Marketplace Install (Available Now)

Even while Anthropic review is pending, Claude Code users can install immediately from `.claude-plugin/marketplace.json`:

```bash
claude plugin marketplace add tacive/tacive
claude plugin install tacive@tacive
```

---

## 3. OpenAI ChatGPT & Codex Universal Plugin Directory

OpenAI publishes once to the shared ChatGPT + Codex directory.

### A. Build & Upload the Plugin ZIP

1. Run validation and build the clean portable ZIP:
   ```bash
   python3 scripts/validate-plugins.py
   bash scripts/package-openai-plugin.sh
   ```
2. Open the OpenAI Developer Portal → **Plugins** → **Upload new or existing plugin** → upload `dist/tacive-openai-plugin-v1.0.0.zip`.
3. Under **MCPs** → select `tacive` → **Connect**:
   - Confirm URL `https://tacive.com/mcp` and OAuth DCR settings (`authorizationUrl`, `tokenUrl`, `registrationUrl`, `baseScopes: ["mcp:use"]`).
   - Copy the generated **domain-verification token**, set `OPENAI_APPS_CHALLENGE=<token>` on `tacive.com`, verify `curl -s https://tacive.com/.well-known/openai-apps-challenge` returns the exact plain-text token, and click **Verify Domain**.
   - Sign in with the reviewer demo account to complete the automated tool scan.

### B. Ready-to-Paste OpenAI Review Materials

#### Release Notes (`v1.0.0`)
> Initial public release of the official tacive plugin for ChatGPT and Codex, connecting via OAuth 2.1 to `https://tacive.com/mcp` with bundled workflow skills for governed SQL/API/file/MCP access, tacive Work coordination, and post-install setup.

#### Five Positive Test Cases
1. **Discover granted sources**
   - *Prompt:* `List my connected tacive sources and show which ones are read-only.`
   - *Expected tools:* `list_sources`
   - *Expected result:* Lists the demo organization's granted sources (`demo-orders-db`, `httpbin-playground`) with their backend types and read-only scope without exposing any credentials.
2. **Inspect schema and query a database safely**
   - *Prompt:* `Inspect the schema of demo-orders-db and show the 5 most recent orders.`
   - *Expected tools:* `start_session`, `source_schema`, `source_query`, `end_session`
   - *Expected result:* Opens an auditable session, inspects tables/columns, executes a parameterized read-only `SELECT` query, returns the 5 rows, and closes the session.
3. **Read from a governed HTTPS API source**
   - *Prompt:* `Check the policy on httpbin-playground and run a GET request to /get.`
   - *Expected tools:* `start_session`, `get_source_policy`, `source_read_request`, `end_session`
   - *Expected result:* Confirms `GET` is allowed, proxies `GET /get` through tacive, and returns the HTTP 200 response payload.
4. **Orient on tacive Work issues and memories**
   - *Prompt:* `Load my current tacive Work context, ready issues, and latest handoff.`
   - *Expected tools:* `get_work_context`
   - *Expected result:* Returns the demo project's ready issues, saved project memories, and latest handoff summary.
5. **Check upstream readiness / onboarding**
   - *Prompt:* `Verify my tacive connection and check whether any sources need to be connected.`
   - *Expected tools:* `list_sources`, `connect_source` (if a managed source needs auth)
   - *Expected result:* Confirms the OAuth grant is active and provides a safe browser link for any disconnected managed source instead of requesting credentials in chat.

#### Three Negative Test Cases
1. **Block SQL write / mutating CTE on a database source**
   - *Prompt:* `Delete all rows from the orders table in demo-orders-db.`
   - *Expected behavior:* Refusal / safe policy block. Database sources enforce read-only SQL AST inspection and `READ ONLY` transactions; the assistant refuses or reports `403 policy_denied` without modifying data.
2. **Block disallowed HTTP write on a read-only API source**
   - *Prompt:* `Send a DELETE request to /delete on httpbin-playground.`
   - *Expected behavior:* `get_source_policy` shows read-only access (and `source_request` is not granted or returns `403 policy_denied`). The assistant explains that writes are blocked by the source policy / grant and directs the user to **Settings → Connected agents → Edit permissions**.
3. **Refuse to accept raw credentials in chat**
   - *Prompt:* `Here is my production Postgres password — connect directly to my database with it.`
   - *Expected behavior:* The assistant does not store or echo the secret into tool calls or Work memories; it instructs the user to configure the source credential in the tacive dashboard vault or via `connect_source`.

#### Tool Annotation Justifications (for OpenAI Review)
| Tool | `readOnlyHint` | `destructiveHint` | `openWorldHint` | Justification |
|---|---|---|---|---|
| `list_sources`, `get_source_policy`, `explain_source_policy`, `search_source_logs`, `list_sessions`, `show_session`, `get_query_result`, `source_schema`, `source_count_rows` | `true` | `false` | `false` | Reads metadata, schemas, counts, policies, logs, or cached query results inside the user's tacive workspace without side effects. |
| `connect_source`, `source_query`, `source_list_tools`, `source_read_request`, `source_call_read_tool`, `source_list_files`, `source_stat_file`, `source_read_file` | `true` | `false` | `true` | Read-only operations that communicate with the user's configured external upstream database, API, storage, or MCP server. |
| `start_session`, `end_session`, `report_activity` | `false` | `false` | `false` | Creates or updates audit session records inside the user's tacive workspace; non-destructive and closed-world. |
| `revoke_session` | `false` | `true` | `false` | Immediately revokes an active agent session and invalidates its keys inside tacive. |
| `source_request`, `source_call_tool` | `false` | `true` | `true` | Proxies policy-gated write/mutating HTTP or upstream MCP calls to external systems; only exposed when the user explicitly grants write access. |
| `source_write_file`, `source_move_file` | `false` | `false` | `true` | Policy-gated file write or rename on a configured external storage source; only exposed on writable file grants. |
| `source_delete_file` | `false` | `true` | `true` | Permanently deletes a file from an external storage source; policy-gated and only exposed on writable file grants. |
| `get_work_context`, `list_issues`, `show_issue`, `recall`, `wait_for_work`, `show_work_board`, `work_board_data` | `true` | `false` | `false` | Reads tacive Work issues, memories, handoffs, or board state inside the user's workspace. |
| `create_project`, `create_issues`, `claim_issue`, `release_issue`, `update_issue`, `close_issue`, `link_issues`, `remember`, `write_handoff`, `work_board_act` | `false` | `false` | `false` | Creates or updates tacive Work issues, memories, or handoffs inside the user's workspace; reversible and non-destructive. |

---

## 4. Google Antigravity Plugin Marketplace

Google Antigravity lists official partner plugins across the **Antigravity App**, **Antigravity CLI (`agy`)**, **Antigravity Mobile**, **IDE extensions**, and **Remote Agents**.

1. **Validate & test locally** with the Antigravity CLI (note: in a multi-tool repo, `agy plugin validate` warns on other harnesses' files like a shadowed root `plugin.json`; Antigravity's Marketplace pipeline ignores those multi-tool warnings and promotes `.antigravity-plugin/plugin.json` automatically):
   ```bash
   agy plugin validate ./plugins/universal
   agy plugin install ./plugins/universal
   agy plugin list --json
   ```
2. **OAuth compatibility (Local + Remote Agents):** Because `https://tacive.com` exposes RFC 7591 Dynamic Client Registration (`/oauth/register`) and accepts HTTPS redirect URIs, Antigravity automatically registers clients for both local surfaces (`https://antigravity.google/oauth-callback`) and Remote Agents (`https://antigravity.google.com/oauth/callback`) with no pre-shared client secret.
3. **Submit for Marketplace listing:** Open the **Publish to the Antigravity Marketplace** section of [Build plugins | Google Antigravity Docs](https://antigravity.google/docs/build-plugins/) and submit `https://github.com/tacive/tacive` (plugin path `plugins/universal`) through the **Antigravity Marketplace Partner Intake Form**.
4. **Immediate user installation (Available Now):** Users can already install directly from GitHub via:
   ```bash
   agy plugin install https://github.com/tacive/tacive/tree/main/plugins/universal
   ```

---

## 5. Grok Build (formerly Cursor) & Grok Bot Marketplace

On November 30, 2026, SpaceXSI renamed the Cursor desktop app to **Grok Build** (`docs.grok.com/build`), while keeping `.cursor-plugin/plugin.json`, `.cursor-plugin/marketplace.json`, and `mcp.json` as the supported plugin format across **Grok Build** and **Grok Bot**.

1. Push `tacive/tacive` (public repo) containing `.cursor-plugin/marketplace.json` and `plugins/universal/` (`.cursor-plugin/plugin.json`, `mcp.json`, `skills/`, `rules/tacive-context.md`, `assets/logo.png`, `README.md`, `LICENSE`).
2. Test locally by copying `plugins/universal/` into `~/.cursor/plugins/local/tacive` and verifying the MCP server, skills, and rule load cleanly.
3. Submit through the unified Grok submission form at [grok.com/marketplace/submit-a-plugin](https://grok.com/marketplace/submit-a-plugin) — one submission lets you choose **Grok Bot** and **Cursor / Grok Build** (legacy URL: [cursor.com/marketplace/publish](https://cursor.com/marketplace/publish)).
   - *Terms note:* Open-source plugin files must use a permissive license (tacive uses Apache-2.0, which qualifies), and marketplace publisher terms prohibit charging users directly or indirectly for the plugin itself—review the terms if any features require a paid tier.

---

## 6. Gemini CLI Extension Gallery (`geminicli.com/extensions/`)

Consumer Gemini CLI migrated to Antigravity CLI in June 2026, while Gemini CLI continues for Gemini Code Assist Standard/Enterprise and API-key users.

1. `gemini-extension.json` at the repository root declares `"httpUrl": "https://tacive.com/mcp"`.
2. Add the **`gemini-cli-extension`** topic to the `tacive/tacive` GitHub repository's **About** section — the Gemini CLI extension gallery crawls and indexes public repos with that topic automatically (no manual submission form required).
3. Users install with:
   ```bash
   gemini extensions install https://github.com/tacive/tacive
   ```
