"""Live GUI test: launch IDA via the MCP server, exercise GUI tools, leave IDA open.

    .venv\\Scripts\\python.exe tests\\gui_test.py <binary-copy>
"""

import asyncio
import json
import os
import sys

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

HOME = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


async def call(s, name, /, **args):
    r = await s.call_tool(name, args)
    text = "".join(c.text for c in r.content if getattr(c, "type", "") == "text")
    print(f"[{'ERR' if r.is_error else 'ok '}] {name} -> {text[:300]}")
    return None if r.is_error else json.loads(text) if text[:1] in "[{" else text


async def main(binary):
    params = StdioServerParameters(command=sys.executable, args=[os.path.join(HOME, "run_server.py")])
    async with stdio_client(params) as (r, w):
        async with ClientSession(r, w) as s:
            await s.initialize()
            inst = await call(s, "launch_ida_gui", path=binary, wait_seconds=120, autonomous=True)
            pid = str(inst["pid"])
            await call(s, "wait_for_analysis", instance=pid)
            md = await call(s, "get_metadata", instance=pid)
            await call(s, "jump_to", addr=md["entry"], instance=pid)
            await call(s, "get_cursor", instance=pid)
            await call(s, "open_pseudocode", addr=md["entry"], instance=pid)
            await call(s, "show_message", text="hello from Claude via ida-mcp", instance=pid)
            await call(s, "rename", addr=md["entry"], new_name="claude_was_here", instance=pid)
            await call(s, "decompile", addr="claude_was_here", instance=pid)
            await call(s, "list_ui_actions", filter="OpenStrings", instance=pid)
            await call(s, "list_instances")
            # launched IDA outlives the MCP server now, so close the test window ourselves
            await call(s, "exit_ida", instance=pid, save=True)
            await asyncio.sleep(3)
            await call(s, "list_instances")


if __name__ == "__main__":
    asyncio.run(main(os.path.abspath(sys.argv[1])))
