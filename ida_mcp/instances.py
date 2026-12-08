"""Shared registry of running IDA instances (GUI plugin or headless worker).

Each instance writes %LOCALAPPDATA%/ida-mcp/instances/<pid>.json containing
its port and a random token. Only stdlib here: it is imported inside IDA too.
"""

from __future__ import annotations

import json
import os
import secrets
import time
from pathlib import Path


def registry_dir() -> Path:
    base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~/.local/share")
    d = Path(base) / "ida-mcp" / "instances"
    d.mkdir(parents=True, exist_ok=True)
    return d


def new_token() -> str:
    return secrets.token_hex(24)


def write_instance(pid: int, **fields) -> Path:
    path = registry_dir() / f"{pid}.json"
    data = {}
    if path.exists():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            data = {}
    data.update(fields)
    data["pid"] = pid
    data["updated"] = time.time()
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
    os.replace(tmp, path)
    return path


def remove_instance(pid: int) -> None:
    try:
        (registry_dir() / f"{pid}.json").unlink()
    except FileNotFoundError:
        pass


def read_instances() -> list[dict]:
    out = []
    for p in registry_dir().glob("*.json"):
        try:
            out.append(json.loads(p.read_text(encoding="utf-8")))
        except Exception:
            continue
    return out


def pid_alive(pid: int) -> bool:
    if os.name == "nt":
        import ctypes

        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        STILL_ACTIVE = 259
        k32 = ctypes.windll.kernel32
        h = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
        if not h:
            return False
        try:
            code = ctypes.c_ulong()
            if not k32.GetExitCodeProcess(h, ctypes.byref(code)):
                return False
            return code.value == STILL_ACTIVE
        finally:
            k32.CloseHandle(h)
    try:
        os.kill(int(pid), 0)
        return True
    except OSError:
        return False
