"""End-to-end smoke test: MCP client -> ida MCP server -> headless idalib worker.

    .venv\\Scripts\\python.exe tests\\smoke_test.py <binary>

Uses a COPY of the binary you pass (the .i64 is written next to it).
"""

import asyncio
import json
import os
import sys

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

HOME = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FAILS = []


async def call(s, name, /, **args):
    r = await s.call_tool(name, args)
    text = "".join(c.text for c in r.content if getattr(c, "type", "") == "text")
    ok = not r.is_error
    print(f"[{'ok ' if ok else 'ERR'}] {name}({', '.join(f'{k}={v!r}'[:60] for k, v in args.items())})")
    if not ok:
        print("      " + text[:800].replace("\n", "\n      "))
        FAILS.append(name)
        return None
    try:
        return json.loads(text)
    except Exception:
        return text


async def main(binary):
    params = StdioServerParameters(command=sys.executable, args=[os.path.join(HOME, "run_server.py")])
    async with stdio_client(params) as (r, w):
        async with ClientSession(r, w) as s:
            await s.initialize()
            tools = await s.list_tools()
            print(f"{len(tools.tools)} tools exposed")

            await call(s, "list_instances")
            inst = await call(s, "open_binary", path=binary, wait_seconds=600)
            if not inst:
                return
            md = await call(s, "get_metadata")
            print("   ", {k: md[k] for k in ("module", "processor", "bits", "function_count", "decompiler", "mode")})
            await call(s, "list_segments")
            funcs = await call(s, "list_functions", count=5)
            await call(s, "list_imports", count=5)
            await call(s, "list_exports")
            strs = await call(s, "list_strings", count=5)
            await call(s, "list_names", count=5)
            entry = md["entry"]
            await call(s, "get_function", addr=entry)
            d = await call(s, "decompile", addr=entry, with_addresses=True)
            if d:
                print("    " + d["pseudocode"][:400].replace("\n", "\n    "))
            await call(s, "disassemble", addr=entry, count=8)
            await call(s, "get_instruction", addr=entry)
            await call(s, "get_basic_blocks", addr=entry)
            await call(s, "get_callees", addr=entry)
            await call(s, "get_callers", addr=funcs["items"][0]["addr"])
            await call(s, "get_call_graph", addr=entry, depth=2)
            await call(s, "get_xrefs_to", addr=funcs["items"][0]["addr"])
            await call(s, "get_xrefs_from", addr=entry)
            await call(s, "get_item_info", addr=entry)
            await call(s, "address_to_file_offset", addr=entry)
            await call(s, "read_bytes", addr=entry, size=16)
            await call(s, "read_value", addr=entry, kind="dword")
            await call(s, "search_bytes", pattern="48 8B ?? ??", max_results=3)
            await call(s, "search_immediate", value=0, max_results=3)
            await call(s, "search_text", text="call", max_results=3)
            if strs and strs["items"]:
                await call(s, "get_xrefs_to", addr=strs["items"][0]["addr"])

            # edits
            await call(s, "rename", addr=entry, new_name="mcp_entry")
            await call(s, "set_comment", addr=entry, comment="set by ida-mcp smoke test")
            await call(s, "set_function_comment", addr=entry, comment="function comment")
            await call(s, "set_decompiler_comment", addr=entry, comment="hexrays comment")
            await call(s, "declare_c_types", c_code="struct mcp_test { int a; char *b; };")
            await call(s, "get_type_definition", name="mcp_test")
            await call(s, "list_local_types", filter="mcp")
            # pick a function that has named locals
            big = await call(s, "list_functions", count=60, include_library=False)
            target = None
            for fn in sorted(big["items"], key=lambda x: -x["size"])[:15]:
                r = await s.call_tool("list_local_variables", {"addr": fn["addr"]})
                if r.is_error:
                    continue
                lvs = json.loads(r.content[0].text)
                named = [v for v in lvs if v["name"] and not v["is_arg"]]
                if named:
                    target = (fn["addr"], named[0]["name"])
                    break
            if target:
                await call(s, "rename_local_variable", addr=target[0], old_name=target[1], new_name="mcp_var")
                await call(s, "set_local_variable_type", addr=target[0], variable="mcp_var", c_type="unsigned int")
                await call(s, "rename_local_variable", addr=target[0], old_name="", new_name="x")  # must fail
                FAILS.remove("rename_local_variable") if "rename_local_variable" in FAILS else None
            await call(s, "set_type", addr=entry, c_declaration="__int64 __fastcall mcp_entry(__int64 a1)")
            p = await call(s, "patch_bytes", addr=entry, hex_bytes="90")
            await call(s, "list_patches")
            await call(s, "revert_patches", start=entry)
            await call(s, "undo")
            res = await call(s, "py_eval", code="result = idc.get_func_name(idaapi.inf_get_start_ea() if hasattr(idaapi,'inf_get_start_ea') else ida_ida.inf_get_start_ea())\nprint('hello from IDA')")
            print("   ", res)
            await call(s, "list_tools")
            await call(s, "save_database")
            await call(s, "close_instance", instance=str(inst["pid"]), save=True)
            await call(s, "list_instances")
    print("\nFAILED:" if FAILS else "\nALL PASSED", FAILS or "")


if __name__ == "__main__":
    asyncio.run(main(os.path.abspath(sys.argv[1])))
