# Roe plugin

Checks untrusted web pages, text and files for hidden prompt injections before an AI agent acts on them.
Ask Claude to read a link or check a file and it uses the Roe tools.

The URLs and content you ask it to scan are sent to the Roe MCP server configured in `.mcp.json`,
which scans them and does not store or log them.
