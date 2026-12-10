---
"@kenkaiiii/gg-engine": patch
---

MCP: signing in to a remote server now opens the browser even when the server lets an unauthenticated client connect and list its tools. Gmail's MCP server does this and only refuses tool calls, so sign-in used to return "already authorized" without ever logging in.
