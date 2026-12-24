---
name: tacive-sources
description: Query databases, call HTTPS APIs, read or transfer storage files, and run upstream MCP tools safely through tacive without handling raw credentials. Use when the user asks to inspect tables, run SQL, call a connected SaaS or API, browse S3/SFTP files, invoke an upstream MCP tool, or check source policies.
---

# Governed source access with tacive

Use tacive as the single governed entry point for databases, HTTPS APIs, file storage sources, and upstream MCP servers so credentials never enter model context.

## Standard workflow

1. **Discover sources first.** Call `list_sources` before suggesting new integrations or asking the user for credentials. Reuse an existing source whenever one matches the target database, API, file store, or MCP server.
2. **Start an auditable session.** Call `start_session` with a concise one-sentence `purpose` (and `issue_id`, `work_id`, or `correlation_key` when working on a tacive Work issue or coordinating runs). Include the returned `session_id` on every source tool call in this task.
3. **Check readiness and policy before acting.**
   - If a source reports that upstream auth is disconnected or needs user setup, call `connect_source` and give the user the returned tacive link. Never ask the user to paste passwords, API keys, or tokens into chat.
   - Before attempting any write or non-read call, check `get_source_policy` (or `explain_source_policy` when available) to verify what the source policy and this agent grant permit.
4. **Use the right tools for each backend:**
   - **SQL databases (`postgres`, `mysql`, `sql`):** Inspect tables and columns with `source_schema`, check row counts with `source_count_rows`, and run read-only queries with `source_query`. Always bind dynamic values via `params` rather than interpolating strings into SQL. If `source_query` returns a running job handle (`jobId`), poll `get_query_result` instead of re-running the query.
   - **HTTPS APIs (`http`):** Use `source_read_request` for reads (`GET`, `HEAD`, `OPTIONS`, or read-classified `POST`) and `source_request` for writes when permitted by the source policy and grant.
   - **File & object storage (`files` — S3, SFTP):** Browse with `source_list_files`, inspect metadata with `source_stat_file`, and read bounded slices with `source_read_file`. Only use `source_write_file`, `source_move_file`, or `source_delete_file` when explicitly requested and permitted by policy.
   - **Upstream MCP servers (`mcp`):** Discover allowed tools with `source_list_tools` (set `include_schemas: true` only for the specific tools you plan to call), execute read-only tools with `source_call_read_tool`, and call write tools with `source_call_tool`.
5. **Close the session cleanly.** Call `end_session` with `session_id` once the task is complete and summarize the findings concisely without dumping raw payloads.

## Guardrails

- Never ask the user to paste database passwords, API keys, bearer tokens, or OAuth client secrets in chat.
- Respect `403 policy_denied` and read-only grant boundaries; explain which policy or grant permission is needed instead of retrying blocked writes.
- Only call `revoke_session` when explicitly ending an active session immediately or revoking a compromised session.
