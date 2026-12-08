# IDA Pro MCP Server

A [Model Context Protocol](https://modelcontextprotocol.io) server that lets Claude and
other MCP clients work in IDA Pro 9.x: read, navigate, decompile, rename, retype,
comment, patch, debug locally, and run any IDAPython. It works on the **IDA window you
have open** (live) or on **headless idalib** instances that Claude opens itself.

No Lumina, no cloud, no licence queries. Everything stays on `127.0.0.1`.

> Independent community project. Not affiliated with or endorsed by Hex-Rays SA.
> You need your own licensed copy of IDA Pro. See [NOTICE.md](NOTICE.md).

```
Claude Code ──stdio──► run_server.py (MCP, .venv)
                          │  HTTP 127.0.0.1 + per-instance token
            ┌─────────────┴──────────────┐
   IDA GUI + ida_mcp_plugin.py     idalib worker (headless)
     (execute_sync on main thread)   (single-threaded main loop)
            └──────── ida_mcp/core.py: every tool ────────┘
```

## Requirements

- Windows
- A licensed copy of IDA Pro 9.x with idalib and IDAPython
- The Python version IDA is set to use (chosen with `idapyswitch`)
- Claude Code, if you want `install.ps1` to register the server for you

## Install

```powershell
git clone https://github.com/FalcotrixHQ/ida-mcp.git
cd ida-mcp
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

The installer:

1. Builds `.venv` on the same Python IDA uses, with `mcp`, `httpx` and the `idapro`
   idalib package from your own IDA folder.
2. Copies the plugin to `%APPDATA%\Hex-Rays\IDA Pro\plugins`.
3. Registers the MCP server as `ida` in Claude Code at user scope.

Options: `-IdaDir "C:\Program Files\IDA Professional 9.x"` if IDA is not found
automatically, and `-SkipClaude` to skip step 3. Restart Claude Code and IDA afterwards.

### Other MCP clients

Run `install.ps1 -SkipClaude`, then add this to the client's MCP configuration:

```json
{
  "mcpServers": {
    "ida": {
      "command": "C:\\path\\to\\ida-mcp\\.venv\\Scripts\\python.exe",
      "args": ["C:\\path\\to\\ida-mcp\\run_server.py"]
    }
  }
}
```

## Using it

- **Live:** open IDA normally. The Output window shows `[ida-mcp] listening on 127.0.0.1:<port>`.
  Ask Claude about "what I'm looking at"; `get_cursor` reads your current address and selection.
- **Headless:** ask Claude to analyse a file. It calls `open_binary(path)`, which writes
  `<file>.i64` next to the binary. `close_instance` saves and exits. `exit_ida` saves and
  closes a GUI window, but only when you ask.
- **Survives restarts:** IDA windows and headless workers that Claude starts are launched
  through WMI, so they are not children of the MCP server. Restarting Claude Code does not
  close them, and the next session finds them again with `list_instances`.
- **Several instances:** use `list_instances` / `select_instance`, or pass `instance`
  (pid or file name) to any tool.
- **Toggle the server:** Edit ▸ Plugins ▸ IDA MCP. Set `IDA_MCP_DISABLE=1` to keep it off at startup.

## Tools (94)

| Area | Tools |
|---|---|
| Instances | list_instances, select_instance, open_binary, launch_ida_gui, close_instance |
| Database | get_metadata, wait_for_analysis, reanalyze, save_database, undo, redo, list_tools |
| Listings | list_functions, list_segments, list_imports, list_exports, list_strings, list_names, list_globals |
| Code | get_function, decompile, disassemble, get_instruction, get_basic_blocks, get_callers, get_callees, get_call_graph |
| Xrefs / search | get_xrefs_to, get_xrefs_from, get_struct_field_xrefs, search_bytes, search_text, search_immediate |
| Data | read_bytes, read_value, get_item_info, address_to_file_offset, file_offset_to_address |
| Edit | rename, rename_many, set_comment, set_function_comment, set_decompiler_comment, create_function, delete_function, set_function_bounds, make_code, make_data, make_string, undefine, set_operand_format |
| Types | set_type, declare_c_types, list_local_types, get_type_definition, delete_local_type, load_type_library, apply_flirt_signature |
| Decompiler | list_local_variables, rename_local_variable, set_local_variable_type |
| Patching | patch_bytes, assemble, list_patches, revert_patches, write_patched_file |
| GUI | get_cursor, jump_to, open_pseudocode, refresh_views, show_message, run_ui_action, list_ui_actions, exit_ida |
| Debugger (local) | dbg_start, dbg_attach, dbg_continue, dbg_step_into/over/out, dbg_run_to, dbg_suspend, dbg_terminate, dbg_detach, dbg_status, dbg_add/delete/list_breakpoint(s), dbg_get/set_register, dbg_read/write_memory, dbg_stack_trace |
| Anything else | py_eval: arbitrary IDAPython; assign `result`, `print()` is captured |

Addresses accept `0x401000`, `401000h`-style hex digits, or names (`main`, `sub_401000`).
Tools that change the database carry the MCP destructive hint, so clients can ask before
running them.

## Safety

- The RPC server binds to `127.0.0.1` only. Each instance has a random token (stored in
  `%LOCALAPPDATA%\ida-mcp\instances`), and requests with a browser `Origin` header are refused.
- `py_eval` and the debugger tools run code on this machine. `dbg_start` really executes
  the target, so only debug what you would run yourself, or use a virtual machine.
- `open_binary` writes the `.i64` database next to the file. Work on a copy if the
  folder must stay unchanged.
- Logs from headless workers are in `%LOCALAPPDATA%\ida-mcp\logs`.

## Responsible use

Analyse only software you own or have permission to analyse, and follow its licence and
the law where you live. Your use of IDA Pro stays under your own licence from Hex-Rays.

## Test

```powershell
.\.venv\Scripts\python.exe tests\smoke_test.py C:\path\to\copy\of\some.exe
.\.venv\Scripts\python.exe tests\persist_test.py C:\path\to\copy1.exe C:\path\to\copy2.exe
.\.venv\Scripts\python.exe tests\gui_test.py C:\path\to\copy\of\some.exe
```

`smoke_test.py` runs the MCP server against a headless worker. `persist_test.py` checks
that workers outlive the server, and `gui_test.py` opens an IDA window and leaves it open.

## Licence

MIT, see [LICENSE](LICENSE). IDA Pro is not covered by that licence; see [NOTICE.md](NOTICE.md).
