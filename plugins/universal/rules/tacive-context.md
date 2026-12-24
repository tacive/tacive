---
trigger: model_decision
description: Route database queries, API requests, storage operations, and upstream MCP calls through tacive sources without placing credentials in context.
---

When accessing external databases, SaaS APIs, object/file storage, or remote MCP servers in a workspace connected to tacive:

1. Call `list_sources` first and reuse an existing tacive source instead of asking the user for raw database URLs, passwords, API keys, or OAuth tokens.
2. Open a session with `start_session` (with a concise `purpose`), include `session_id` on source calls, and close with `end_session`.
3. For SQL sources, inspect schema with `source_schema` and bind dynamic values through `params` in `source_query`.
4. For HTTP sources, check `get_source_policy` before attempting writes and send requests via `source_read_request` (reads) or `source_request` (writes).
5. For file storage sources, browse with `source_list_files` / `source_stat_file` and read bounded slices with `source_read_file`.
6. Never ask the user to paste secrets into chat or commit secrets into the repository.
