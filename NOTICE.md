# Notices

This is an independent, community project. It is not affiliated with, endorsed by,
or sponsored by Hex-Rays SA.

"IDA", "IDA Pro" and "Hex-Rays" are trademarks of Hex-Rays SA. They are used here only
to say which application this server works with.

## What this repository does not contain

- No part of IDA Pro, idalib, the Hex-Rays decompiler or the IDA SDK. No binaries,
  libraries, headers, type libraries, signatures or licence files from Hex-Rays.
- No licence keys, and no code that checks, bypasses or changes IDA's licensing.
- No connection to Lumina or any other Hex-Rays online service.

The code calls IDA only through the public IDAPython API, inside a copy of IDA that the
user already has. `install.ps1` installs the `idapro` Python package from the user's
own IDA installation folder; it downloads nothing from Hex-Rays.

## What you need, and what you are responsible for

You need your own licensed copy of IDA Pro 9.x that includes idalib and IDAPython.
Your use of IDA stays under your licence agreement with Hex-Rays.

Reverse engineering, debugging and patching may be restricted by software licences and
by law where you live. Analyse only software you own or have permission to analyse,
and follow the licence terms of that software.

## Third-party packages

Installed by `install.ps1` from PyPI, not included in this repository:

- [MCP Python SDK](https://github.com/modelcontextprotocol/python-sdk) (`mcp`), MIT licence
- [HTTPX](https://github.com/encode/httpx) (`httpx`), BSD 3-Clause licence
