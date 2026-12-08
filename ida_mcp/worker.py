"""Headless IDA worker built on idalib.

    python -m ida_mcp.worker <binary-or-idb> [--no-analysis]

Opens the file with idalib, registers itself in the instance registry and
serves the same RPC API as the GUI plugin, single-threaded on the main thread
(idalib requires all calls from the thread that initialized it).
"""

from __future__ import annotations

import argparse
import os
import sys


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("path")
    ap.add_argument("--no-analysis", action="store_true")
    ap.add_argument("--port", type=int, default=0)
    ap.add_argument("--log", default=os.environ.get("IDA_MCP_LOG", ""))
    a = ap.parse_args()

    if a.log:  # spawned via WMI: no inherited handles, so log to a file ourselves
        f = open(a.log, "a", buffering=1, encoding="utf-8", errors="replace")
        sys.stdout = sys.stderr = f
        import faulthandler

        faulthandler.enable(f)

    from ida_mcp import instances

    pid = os.getpid()
    path = os.path.abspath(a.path)
    instances.write_instance(pid, mode="headless", state="loading", input=path,
                             spawn_id=os.environ.get("IDA_MCP_SPAWN_ID"))

    try:
        import idapro  # must be first IDA import

        rc = idapro.open_database(path, not a.no_analysis)
        if rc != 0:
            instances.write_instance(pid, state="failed", error=f"open_database returned {rc}")
            return 2
        import ida_auto

        if not a.no_analysis:
            ida_auto.auto_wait()

        from ida_mcp import rpc

        token = instances.new_token()
        state = {"running": True, "save": True}

        def on_shutdown(params):
            state["running"] = False
            state["save"] = bool(params.get("save", True))

        info = {"mode": "headless", "input": path, "_on_shutdown": on_shutdown}
        srv = rpc.make_server(a.port, token, lambda fn: fn(), info, threaded=False)
        srv.timeout = 0.5
        instances.write_instance(pid, port=srv.server_address[1], token=token, state="ready")
        print(f"[ida-mcp worker] ready on 127.0.0.1:{srv.server_address[1]} for {path}", flush=True)
        try:
            while state["running"]:
                srv.handle_request()
        except KeyboardInterrupt:
            pass
        finally:
            srv.server_close()
            idapro.close_database(state["save"])
        return 0
    except Exception as e:
        instances.write_instance(pid, state="failed", error=f"{type(e).__name__}: {e}")
        raise
    finally:
        try:
            st = [i for i in instances.read_instances() if i.get("pid") == pid]
            if not st or st[0].get("state") != "failed":
                instances.remove_instance(pid)
        except Exception:
            pass


if __name__ == "__main__":
    sys.exit(main())
