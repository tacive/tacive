# tacive

Give your AI assistant governed access to PostgreSQL, MySQL, SQL data warehouses, HTTPS APIs, and upstream MCP servers without ever putting database passwords, API keys, or OAuth refresh tokens into the conversation.

## What this plugin includes

- **Remote MCP connection (`https://tacive.com/mcp`)**: Authenticates with OAuth 2.1 so you choose the exact organization, sources, read-only or write scope, and optional Work board permissions on the consent screen.
- **Governed source workflow skill (`tacive-sources`)**: Guides your assistant to open an auditable session, inspect available sources and policies, run read-only SQL queries or governed API and MCP tool calls, and close the session when finished.
- **Persistent work coordination skill (`tacive-work`)**: Helps your assistant orient on ready issues, project memories, and session handoffs when tacive Work is enabled on your grant.
- **Onboarding and setup skill (`tacive-setup`)**: Verifies connected sources, checks upstream credential readiness, and helps migrate existing MCP servers into tacive.

## How to use it

1. Install the plugin and connect your tacive account through the OAuth 2.1 browser flow.
2. On the consent screen, select the organization and the sources or capabilities you want the assistant to access. API sources default to read-only, and database queries run under SQL AST read-only guardrails.
3. Ask your assistant to list your granted sources, inspect a database schema, query records, call an API source, or pick up work from your project board.

You can adjust source permissions or revoke a connected agent at any time from **Settings → Connected agents** in tacive without reinstalling the plugin.

## Data handling and privacy

This plugin contains only manifest files, workflow instructions, and the public MCP endpoint URL. It stores no credentials or user data locally and runs no background scripts.

When you invoke a tacive tool, your client sends the tool arguments and your OAuth 2.1 access token over HTTPS to `https://tacive.com/mcp`. tacive enforces your organization's access policies, injects managed upstream credentials at the edge when forwarding requests to your configured sources, and records request telemetry and agent session timelines in your tacive workspace. Review our [Privacy Policy](https://tacive.com/privacy), [Terms of Service](https://tacive.com/terms), and [Security overview](https://tacive.com/security), or contact [tacive support](https://tacive.com/contact) for assistance.
