# Zero-Trust Enabled Secure Linux Automation System Using MCP

## Project overview
This prototype exposes a Linux command tool through the Model Context Protocol (MCP).
Requests are evaluated by an allowlist policy before execution.
Allowed and rejected decisions are recorded in SQLite and displayed in a dashboard.

## Project location
~/mcp-execution-demo

## Files
- server.py: MCP server, policy engine and HTTP server.
- index.html: dashboard frontend.
- Dockerfile: container build configuration.
- requirements.txt: container dependency list.
- data/audit.db: SQLite audit history.
- mcp_client_test.py: Python MCP client used for testing.

## Technologies
- Ubuntu / WSL2
- Python
- MCP Python SDK 1.x
- FastMCP
- STDIO transport
- Docker
- SQLite
- HTML
- Claude Desktop (optional MCP client)

## MCP test
Activate the virtual environment first:

source mcp-test-env/bin/activate

Run the MCP test client:

AUDIT_DB="$HOME/mcp-execution-demo/data/audit.db" python mcp_client_test.py

The test client discovers run_command and submits a harmless whoami request.

## Dashboard
Dashboard URL on the original machine:
http://localhost:8080

## Audit records
sqlite3 data/audit.db "SELECT id, tool, decision, reason FROM events ORDER BY id;"

## Statistics
curl -s http://localhost:8080/api/stats

## Security note
This is a prototype, not a production-hardened zero-trust platform.
Never execute destructive commands during a demonstration.
