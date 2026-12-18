import json
import os
import sqlite3
import subprocess
import time
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

DB = os.environ.get("AUDIT_DB", "/app/data/audit.db")

SAFE_COMMANDS = {
    "pwd": ["pwd"],
    "whoami": ["whoami"],
    "date": ["date"],
    "uptime": ["uptime"],
    "df": ["df", "-h"],
    "free": ["free", "-h"],
    "uname": ["uname", "-a"],
    "ls": ["ls", "-la"],
}

def init_db():
    os.makedirs(os.path.dirname(DB), exist_ok=True)
    with sqlite3.connect(DB) as con:
        con.execute("""
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                tool TEXT,
                arguments TEXT,
                decision TEXT,
                reason TEXT,
                output TEXT
            )
        """)

def record(tool, arguments, decision, reason, output):
    with sqlite3.connect(DB) as con:
        con.execute("""
            INSERT INTO events(timestamp, tool, arguments, decision, reason, output)
            VALUES(?,?,?,?,?,?)
        """, (
            time.strftime("%Y-%m-%d %H:%M:%S"),
            tool,
            json.dumps(arguments),
            decision,
            reason,
            output
        ))

def execute_policy(command):
    command = command.strip()

    if command not in SAFE_COMMANDS:
        reason = "Command is not in the permitted command allowlist."
        record("run_command", {"command": command}, "REJECT", reason, "")
        return {
            "decision": "REJECT",
            "reason": reason,
            "output": ""
        }

    try:
        result = subprocess.run(
            SAFE_COMMANDS[command],
            capture_output=True,
            text=True,
            timeout=10
        )
        output = result.stdout + result.stderr
        decision = "ALLOW" if result.returncode == 0 else "ERROR"
        reason = "Allowlist policy passed." if decision == "ALLOW" else "Command returned an error."

        record("run_command", {"command": command}, decision, reason, output)

        return {
            "decision": decision,
            "reason": reason,
            "output": output
        }
    except Exception as e:
        record("run_command", {"command": command}, "ERROR", str(e), "")
        return {
            "decision": "ERROR",
            "reason": str(e),
            "output": ""
        }

def execute_soc_policy(operation):
    allowed_operations = {
        "hostname": ["hostname"],
        "uptime": ["uptime"],
        "system_info": ["uname", "-a"],
        "disk_usage": ["df", "-h"],
    }

    if operation not in allowed_operations:
        reason = "Operation is not permitted by the SOC policy."
        record("soc_inspect", {"operation": operation}, "REJECT", reason, "")
        return {
            "decision": "REJECT",
            "reason": reason,
            "output": ""
        }

    try:
        result = subprocess.run(
            allowed_operations[operation],
            capture_output=True,
            text=True,
            timeout=10
        )
        output = result.stdout + result.stderr
        decision = "ALLOW" if result.returncode == 0 else "ERROR"
        reason = "SOC policy passed." if decision == "ALLOW" else "Inspection returned an error."

        record("soc_inspect", {"operation": operation}, decision, reason, output)

        return {
            "decision": decision,
            "reason": reason,
            "output": output
        }

    except Exception as e:
        record("soc_inspect", {"operation": operation}, "ERROR", str(e), "")
        return {
            "decision": "ERROR",
            "reason": str(e),
            "output": ""
        }


def get_events():
    with sqlite3.connect(DB) as con:
        con.row_factory = sqlite3.Row
        rows = con.execute("""
            SELECT * FROM events ORDER BY id DESC
        """).fetchall()
        return [dict(row) for row in rows]

def start_mcp():
    from mcp.server.fastmcp import FastMCP

    mcp = FastMCP("Zero Trust Linux Monitor")

    @mcp.tool()
    def soc_inspect(operation: str) -> dict:
        """Perform approved read-only SOC system investigations."""
        return execute_soc_policy(operation)

    @mcp.tool()
    def run_command(command: str) -> dict:
        """Run an allowlisted Linux command through the Zero Trust policy monitor."""
        return execute_policy(command)

    mcp.run(transport="stdio")

class Handler(BaseHTTPRequestHandler):
    def send_json(self, data):
        raw = json.dumps(data).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/api/history":
            self.send_json(get_events())
            return

        if path == "/api/stats":
            events = get_events()
            self.send_json({
                "total": len(events),
                "allowed": sum(e["decision"] == "ALLOW" for e in events),
                "rejected": sum(e["decision"] == "REJECT" for e in events),
                "errors": sum(e["decision"] == "ERROR" for e in events),
            })
            return

        if path == "/":
            with open("index.html", encoding="utf-8") as f:
                raw = f.read().encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return

        self.send_error(404)

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        if path != "/api/test":
            self.send_error(404)
            return

        size = int(self.headers.get("Content-Length", 0))
        data = json.loads(self.rfile.read(size))
        result = execute_policy(data.get("command", ""))
        self.send_json(result)

if __name__ == "__main__":
    init_db()

    if os.environ.get("MODE") == "mcp":
        start_mcp()
    else:
        HTTPServer(("0.0.0.0", 8000), Handler).serve_forever()
