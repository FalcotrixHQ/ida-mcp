"""Minimal token-protected JSON-RPC over HTTP, bound to 127.0.0.1 only.

Runs inside IDA (GUI plugin, threaded server + execute_sync) or inside the
headless idalib worker (single-threaded, main thread). Stdlib only.
"""

from __future__ import annotations

import hmac
import json
import os
import traceback
from http.server import BaseHTTPRequestHandler, HTTPServer, ThreadingHTTPServer
from typing import Callable

from . import core

MAX_BODY = 64 * 1024 * 1024


def make_handler(token: str, runner: Callable[[Callable[[], object]], object], info: dict):
    class Handler(BaseHTTPRequestHandler):
        server_version = "ida-mcp/1.0"

        def log_message(self, fmt, *args):  # keep IDA output window clean
            pass

        def _send(self, code: int, obj) -> None:
            body = json.dumps(obj, default=str).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _authorized(self) -> bool:
            got = self.headers.get("X-IDA-MCP-Token", "")
            return hmac.compare_digest(got, token)

        def do_GET(self):
            if self.path == "/health":
                pub = {k: v for k, v in info.items() if not k.startswith("_")}
                self._send(200, {"ok": True, "pid": os.getpid(), **pub})
            else:
                self._send(404, {"error": "not found"})

        def do_POST(self):
            # Reject browser-originated requests outright (CSRF / DNS rebinding).
            if self.headers.get("Origin"):
                return self._send(403, {"error": {"message": "cross-origin requests refused"}})
            if not self._authorized():
                return self._send(401, {"error": {"message": "bad token"}})
            if self.path != "/rpc":
                return self._send(404, {"error": {"message": "not found"}})
            try:
                n = int(self.headers.get("Content-Length", "0"))
                if n > MAX_BODY:
                    return self._send(413, {"error": {"message": "request too large"}})
                req = json.loads(self.rfile.read(n) or b"{}")
                method = req.get("method", "")
                params = req.get("params") or {}
            except Exception as e:
                return self._send(400, {"error": {"message": f"bad request: {e}"}})

            if method == "_shutdown":
                self._send(200, {"result": "shutting down"})
                cb = info.get("_on_shutdown")
                if callable(cb):
                    cb(params)
                return

            box: dict = {}

            def work():
                try:
                    box["result"] = core.call(method, params)
                except core.ToolError as e:
                    box["error"] = {"message": str(e), "kind": "tool"}
                except Exception as e:
                    box["error"] = {
                        "message": f"{type(e).__name__}: {e}",
                        "kind": "exception",
                        "traceback": traceback.format_exc(limit=8),
                    }
                return 1

            try:
                runner(work)
            except Exception as e:
                box["error"] = {"message": f"dispatch failed: {e}", "kind": "dispatch"}
            if "error" in box:
                self._send(200, {"error": box["error"]})
            else:
                self._send(200, {"result": box.get("result")})

    return Handler


def make_server(port: int, token: str, runner, info: dict, threaded: bool) -> HTTPServer:
    cls = ThreadingHTTPServer if threaded else HTTPServer
    # info is shared by reference so callbacks added later are visible
    handler = make_handler(token, runner, info)
    srv = cls(("127.0.0.1", port), handler)
    srv.daemon_threads = True
    return srv
