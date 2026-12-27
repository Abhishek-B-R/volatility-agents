#!/usr/bin/env python3
"""Drive two published tool servers with the official Python client, then idle.

Nothing here is a stand-in: the client library, the file server (Node.js) and
the time server (Python) are the released packages named in the lock files.
"""

import asyncio

from mcp import Client, StdioServerParameters
from mcp.client.stdio import stdio_client

FILES = StdioServerParameters(
    command="/opt/real/node", args=["/opt/real/node_modules/.bin/mcp-server-filesystem", "/srv/project"]
)
TIME = StdioServerParameters(
    command="python3",
    args=["-m", "mcp_server_time", "--local-timezone", "UTC"],
    env={"PYTHONPATH": "/opt/real/python"},
)


async def main() -> None:
    async with Client(stdio_client(FILES)) as files, Client(stdio_client(TIME)) as clock:
        await files.list_tools()
        await clock.list_tools()
        await files.call_tool("read_text_file", {"path": "/srv/project/README.txt"})
        await clock.call_tool("get_current_time", {"timezone": "Asia/Kolkata"})
        await files.call_tool("write_file", {"path": "/srv/project/plan.txt", "content": "step one"})
        await files.call_tool("list_directory", {"path": "/srv/project"})
        await clock.call_tool(
            "convert_time", {"source_timezone": "UTC", "time": "09:00", "target_timezone": "Asia/Kolkata"}
        )
        with open("/run/assistant.done", "w") as handle:
            handle.write("done\n")
        await asyncio.sleep(1_000_000)


asyncio.run(main())
