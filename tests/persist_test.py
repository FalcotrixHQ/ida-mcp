"""Instances must survive the MCP server exiting and be re-discovered by a new one.

    .venv\\Scripts\\python.exe tests\\persist_test.py <binary-copy-1> <binary-copy-2>
"""

import asyncio
import json
import os
import sys

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

HOME = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PARAMS = StdioServerParameters(command=sys.executable, args=[os.path.join(HOME, "run_server.py")])


async def session(fn):
    async with stdio_client(PARAMS) as (r, w):
        async with ClientSession(r, w) as s:
            await s.initialize()
            return await fn(s)


async def j(s, name, **a):
    r = await s.call_tool(name, a)
    t = r.content[0].text
    if r.is_error:
        raise SystemExit(f"{name} failed: {t}")
    return json.loads(t)


async def main(b1, b2):
    async def first(s):
        h = await j(s, "open_binary", path=b1)
        g = await j(s, "launch_ida_gui", path=b2, autonomous=True, wait_seconds=120)
        print("opened headless", h["pid"], "detached:", h["survives_mcp_restart"])
        print("opened gui     ", g["pid"], "detached:", g["survives_mcp_restart"])
        return h["pid"], g["pid"]

    hpid, gpid = await session(first)
    print("--- first MCP server exited ---")

    async def second(s):
        live = await j(s, "list_instances")
        pids = {i["pid"]: i["mode"] for i in live}
        print("rediscovered:", pids)
        assert hpid in pids and gpid in pids, "instance did not survive"
        f = await j(s, "list_functions", count=1, instance=str(hpid))
        print("headless still answers, functions:", f["total"])
        c = await j(s, "get_cursor", instance=str(gpid))
        print("gui still answers, cursor:", c["addr"])
        await j(s, "close_instance", instance=str(hpid), save=True)
        await j(s, "py_eval", code="import ida_pro; ida_pro.qexit(0)", instance=str(gpid)) if False else None

    await session(second)
    print("PERSIST OK")


if __name__ == "__main__":
    asyncio.run(main(os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2])))
