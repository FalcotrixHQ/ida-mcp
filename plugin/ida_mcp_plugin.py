"""IDA Pro plugin: exposes the open database to the ida-mcp server.

Installed into %APPDATA%/Hex-Rays/IDA Pro/plugins by install.ps1. Starts a
token-protected JSON-RPC server on 127.0.0.1 when IDA starts; every request is
executed on IDA's main thread via execute_sync, so it is safe to use while you
work. Edit > Plugins > "IDA MCP" toggles the server. Set IDA_MCP_DISABLE=1 to
keep it off.
"""

import os
import sys
import threading

IDA_MCP_HOME = r"__IDA_MCP_HOME__"
if IDA_MCP_HOME not in sys.path:
    sys.path.insert(0, IDA_MCP_HOME)

import ida_idaapi
import ida_kernwin

from ida_mcp import instances, rpc


def _main_thread_runner(fn):
    box = {}

    def thunk():
        box["r"] = fn()
        return 1

    ida_kernwin.execute_sync(thunk, ida_kernwin.MFF_WRITE)
    return box.get("r")


class _Server:
    def __init__(self):
        self.httpd = None
        self.thread = None

    def start(self):
        if self.httpd:
            return
        token = instances.new_token()
        port = int(os.environ.get("IDA_MCP_PORT", "0"))
        info = {"mode": "gui"}
        self.httpd = rpc.make_server(port, token, _main_thread_runner, info, threaded=True)
        real_port = self.httpd.server_address[1]
        instances.write_instance(os.getpid(), port=real_port, token=token, mode="gui", state="ready",
                                 spawn_id=os.environ.get("IDA_MCP_SPAWN_ID"))
        self.thread = threading.Thread(target=self.httpd.serve_forever, name="ida-mcp", daemon=True)
        self.thread.start()
        print(f"[ida-mcp] listening on 127.0.0.1:{real_port}")

    def stop(self):
        if not self.httpd:
            return
        try:
            self.httpd.shutdown()
            self.httpd.server_close()
        finally:
            self.httpd = None
            instances.remove_instance(os.getpid())
            print("[ida-mcp] stopped")


SERVER = _Server()


class IdaMcpPlugin(ida_idaapi.plugin_t):
    flags = ida_idaapi.PLUGIN_FIX
    comment = "Expose IDA to Claude via MCP"
    help = "Toggles the ida-mcp local server"
    wanted_name = "IDA MCP"
    wanted_hotkey = ""

    def init(self):
        # -A sets cvar.batch too, so gate on "is this the GUI" (idat/-B runs are skipped)
        if os.environ.get("IDA_MCP_DISABLE") != "1" and ida_kernwin.is_idaq():
            try:
                SERVER.start()
            except Exception as e:
                print(f"[ida-mcp] failed to start: {e}")
        return ida_idaapi.PLUGIN_KEEP

    def run(self, arg):
        if SERVER.httpd:
            SERVER.stop()
        else:
            SERVER.start()

    def term(self):
        SERVER.stop()


def PLUGIN_ENTRY():
    return IdaMcpPlugin()
