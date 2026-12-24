---
name: tacive-setup
description: Onboard and verify a tacive connection, check granted sources and upstream auth readiness, and guide migrating existing MCP servers or adding workspace instructions. Use right after installing tacive or when troubleshooting missing sources or permissions.
---

# Set up and verify tacive

Run this quick checklist when the user first installs the tacive plugin or asks to verify their connection.

## Onboarding steps

1. **Verify the connection.** Call `list_sources` to confirm the OAuth grant is active and show the user which organization sources are currently accessible, grouped by backend (`postgres`, `mysql`, `http`, `files`, `mcp`) and read/write scope.
2. **Check upstream readiness.** For any managed source reporting that it needs user sign-in or credentials, call `connect_source` and share the returned tacive dashboard link so the user can connect it safely in their browser. Never ask for secrets in chat.
3. **Explain empty or restricted grants clearly.**
   - If no sources appear yet, tell the user they can add a database, API, file storage source, or upstream MCP server in tacive or widen the grant under **Settings → Connected agents → Edit permissions** without reinstalling the plugin.
   - If they only see read-only access on an API or file source and need writes, explain that writes are enabled per source under **Settings → Connected agents → Edit permissions**.
4. **Optional next steps for coding workspaces:**
   - Offer the `use_source` MCP prompt to generate a concise snippet for `AGENTS.md` or `CLAUDE.md` so future sessions reuse the right sources immediately.
   - If the user has standalone remote MCP servers configured in their client, offer the `migrate_mcp` prompt to move them behind tacive one at a time.
