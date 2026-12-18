import asyncio
import os
import sys
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

async def main():
    params = StdioServerParameters(
        command=sys.executable,
        args=["server.py"],
        env={
            **os.environ,
            "MODE": "mcp",
            "AUDIT_DB": os.path.expanduser("~/mcp-execution-demo/data/audit.db")
        }
    )

    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()

            tools = await session.list_tools()
            print("Available MCP tools:")
            for tool in tools.tools:
                print("-", tool.name)

            for operation in ["hostname", "uptime", "delete_logs"]:
                print(f"\n--- SOC request: {operation} ---")

                result = await session.call_tool(
                    "soc_inspect",
                    arguments={"operation": operation}
                )

                for content in result.content:
                    if hasattr(content, "text"):
                        print(content.text)

asyncio.run(main())
