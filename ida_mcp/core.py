"""All IDA operations exposed over MCP.

Every function decorated with @tool becomes an MCP tool. The MCP server
imports this module WITHOUT IDA to read names, signatures and docstrings, so
IDA imports are guarded and only used inside function bodies.

Addresses: every `addr`-like parameter accepts a hex string ("0x401000"),
a decimal/hex number, or a symbol name ("main", "sub_401000").
Results return addresses as "0x..." strings.

Local features only: no Lumina, no cloud services, no license queries.
"""

from __future__ import annotations

import contextlib
import inspect
import io
import json
import re
import traceback
from typing import Any, Callable, Optional

try:  # pragma: no cover - only available inside IDA / idalib
    import ida_auto
    import ida_bytes
    import ida_dbg
    import ida_entry
    import ida_funcs
    import ida_gdl
    import ida_ida
    import ida_idaapi
    import ida_idd
    import ida_kernwin
    import ida_lines
    import ida_loader
    import ida_nalt
    import ida_name
    import ida_segment
    import ida_typeinf
    import ida_ua
    import ida_xref
    import idautils
    import idc

    IN_IDA = True
except ImportError:  # imported by the MCP server for metadata only
    IN_IDA = False

import warnings

# IDA 9.4 marks several still-supported 9.x APIs deprecated; keep logs readable.
warnings.filterwarnings("ignore", category=DeprecationWarning)

BADADDR = 0xFFFFFFFFFFFFFFFF


class ToolError(Exception):
    """An expected failure reported back to the model as a clean message."""


TOOLS: dict[str, dict] = {}


def tool(category: str, gui_only: bool = False, mutates: bool = False):
    def deco(fn: Callable):
        TOOLS[fn.__name__] = {
            "fn": fn,
            "category": category,
            "gui_only": gui_only,
            "mutates": mutates,
        }
        return fn

    return deco


def call(name: str, params: dict) -> Any:
    entry = TOOLS.get(name)
    if entry is None:
        raise ToolError(f"unknown tool '{name}'")
    if entry["gui_only"] and not is_gui():
        raise ToolError(f"'{name}' needs the IDA GUI; this instance is headless")
    fn = entry["fn"]
    sig = inspect.signature(fn)
    unknown = set(params) - set(sig.parameters)
    if unknown:
        raise ToolError(f"unknown parameter(s) for {name}: {sorted(unknown)}")
    try:
        sig.bind(**params)
    except TypeError as e:
        raise ToolError(f"bad arguments for {name}: {e}")
    return fn(**params)


# ---------------------------------------------------------------- helpers


def is_gui() -> bool:
    try:
        return bool(ida_kernwin.is_idaq())
    except Exception:
        return False


def hx(ea: int) -> str:
    return f"{ea:#x}"


def ea_of(value: Any) -> int:
    """Resolve an address / name / number to an effective address."""
    if isinstance(value, int):
        return value
    s = str(value).strip()
    if not s:
        raise ToolError("empty address")
    if s[0].isdigit():
        if s[-1] in "hH" and re.fullmatch(r"[0-9A-Fa-f]+[hH]", s):
            return int(s[:-1], 16)
        try:
            return int(s, 0)
        except ValueError:
            try:
                return int(s, 16)
            except ValueError:
                pass
    ea = ida_name.get_name_ea(BADADDR, s)
    if ea != BADADDR:
        return ea
    m = re.fullmatch(r"(?:sub|loc|off|byte|word|dword|qword|unk|asc|stru)_([0-9A-Fa-f]+)", s)
    if m:
        return int(m.group(1), 16)
    raise ToolError(f"cannot resolve address or name '{s}'")


def func_of(value: Any):
    ea = ea_of(value)
    f = ida_funcs.get_func(ea)
    if f is None:
        raise ToolError(f"no function contains {hx(ea)}")
    return f


def name_at(ea: int) -> str:
    return ida_name.get_name(ea) or ""


def demangled(name: str) -> Optional[str]:
    if not name:
        return None
    d = ida_name.demangle_name(name, ida_name.MNG_SHORT_FORM)
    return d if d and d != name else None


def page(items: list, offset: int, count: int) -> dict:
    offset = max(0, int(offset))
    count = max(1, min(int(count), 5000))
    chunk = items[offset : offset + count]
    nxt = offset + len(chunk)
    return {
        "total": len(items),
        "offset": offset,
        "count": len(chunk),
        "next_offset": nxt if nxt < len(items) else None,
        "items": chunk,
    }


def match(filter_text: str, *fields: Optional[str]) -> bool:
    if not filter_text:
        return True
    if filter_text.startswith("re:"):
        rx = re.compile(filter_text[3:], re.I)
        return any(f and rx.search(f) for f in fields)
    ft = filter_text.lower()
    return any(f and ft in f.lower() for f in fields)


def disasm_line(ea: int) -> str:
    return ida_lines.tag_remove(ida_lines.generate_disasm_line(ea, 0) or "")


def parse_tinfo(decl: str):
    tif = ida_typeinf.tinfo_t()
    d = decl.strip()
    if not d.endswith(";"):
        d += ";"
    if ida_typeinf.parse_decl(tif, None, d, ida_typeinf.PT_SIL) is None:
        # maybe it's just a bare type name
        tif2 = ida_typeinf.tinfo_t()
        if tif2.get_named_type(None, decl.strip().rstrip(";")):
            return tif2
        raise ToolError(f"cannot parse C declaration: {decl}")
    return tif


def hexrays():
    import ida_hexrays

    if not ida_hexrays.init_hexrays_plugin():
        raise ToolError("Hex-Rays decompiler is not available for this processor")
    return ida_hexrays


def decompile_func(ea: int):
    hr = hexrays()
    f = func_of(ea)
    err = hr.hexrays_failure_t()
    cfunc = hr.decompile(f.start_ea, err, hr.DECOMP_NO_WAIT)
    if cfunc is None:
        raise ToolError(f"decompilation failed at {hx(f.start_ea)}: {err.desc()} ({hx(err.errea)})")
    return cfunc


def find_lvar(cfunc, name: str):
    if not name:
        raise ToolError("variable name is empty; use list_local_variables to see names")
    for lv in cfunc.get_lvars():
        if lv.name == name:
            return lv
    names = [lv.name for lv in cfunc.get_lvars()]
    raise ToolError(f"no local variable '{name}'. Locals: {names}")


def func_summary(f) -> dict:
    name = ida_funcs.get_func_name(f.start_ea)
    return {
        "addr": hx(f.start_ea),
        "end": hx(f.end_ea),
        "size": f.size(),
        "name": name,
        "demangled": demangled(name),
        "is_library": bool(f.flags & ida_funcs.FUNC_LIB),
        "is_thunk": bool(f.flags & ida_funcs.FUNC_THUNK),
    }


def xref_type(t: int) -> str:
    try:
        return idautils.XrefTypeName(t)
    except Exception:
        return str(t)


# ---------------------------------------------------------------- database / meta


@tool("database")
def get_metadata() -> dict:
    """Database overview: input file, hashes, architecture, bitness, address range, entry point, analysis state, GUI/headless mode."""
    md5 = ida_nalt.retrieve_input_file_md5()
    sha = ida_nalt.retrieve_input_file_sha256()
    return {
        "input_path": ida_nalt.get_input_file_path(),
        "idb_path": ida_loader.get_path(ida_loader.PATH_TYPE_IDB),
        "module": ida_nalt.get_root_filename(),
        "md5": md5.hex() if md5 else None,
        "sha256": sha.hex() if sha else None,
        "processor": ida_ida.inf_get_procname(),
        "bits": 64 if ida_ida.inf_is_64bit() else (32 if ida_ida.inf_is_32bit_exactly() else 16),
        "file_type": ida_loader.get_file_type_name(),
        "image_base": hx(ida_nalt.get_imagebase()),
        "min_ea": hx(ida_ida.inf_get_min_ea()),
        "max_ea": hx(ida_ida.inf_get_max_ea()),
        "entry": hx(ida_ida.inf_get_start_ea()),
        "function_count": ida_funcs.get_func_qty(),
        "segment_count": ida_segment.get_segm_qty(),
        "analysis_done": bool(ida_auto.auto_is_ok()),
        "mode": "gui" if is_gui() else "headless",
        "decompiler": _has_decompiler(),
    }


def _has_decompiler() -> bool:
    try:
        import ida_hexrays

        return bool(ida_hexrays.init_hexrays_plugin())
    except Exception:
        return False


@tool("database")
def wait_for_analysis() -> dict:
    """Block until IDA's auto-analysis queue is empty. Call after loading or large edits."""
    ida_auto.auto_wait()
    return {"analysis_done": bool(ida_auto.auto_is_ok())}


@tool("database", mutates=True)
def reanalyze(start: str = "", end: str = "") -> dict:
    """Re-run auto-analysis on [start, end) or the whole database if omitted, then wait for it."""
    s = ea_of(start) if start else ida_ida.inf_get_min_ea()
    e = ea_of(end) if end else ida_ida.inf_get_max_ea()
    ida_auto.plan_and_wait(s, e)
    return {"start": hx(s), "end": hx(e), "analysis_done": bool(ida_auto.auto_is_ok())}


@tool("database", mutates=True)
def save_database(path: str = "") -> dict:
    """Save the IDB/I64. Empty path saves in place; otherwise saves a copy to `path`."""
    target = path or ida_loader.get_path(ida_loader.PATH_TYPE_IDB)
    if not ida_loader.save_database(target, 0):
        raise ToolError(f"save_database failed for {target}")
    return {"saved": True, "path": target}


@tool("database", mutates=True)
def undo() -> dict:
    """Undo the last database change (like Ctrl+Z)."""
    import ida_undo

    return {"undone": bool(ida_undo.perform_undo())}


@tool("database", mutates=True)
def redo() -> dict:
    """Redo the last undone change (like Ctrl+Shift+Z)."""
    import ida_undo

    return {"redone": bool(ida_undo.perform_redo())}


# ---------------------------------------------------------------- listings


@tool("listing")
def list_functions(filter: str = "", offset: int = 0, count: int = 200, include_library: bool = True) -> dict:
    """List functions (paged). `filter` is a case-insensitive substring of the name, or 're:<regex>'."""
    items = []
    for ea in idautils.Functions():
        f = ida_funcs.get_func(ea)
        s = func_summary(f)
        if not include_library and s["is_library"]:
            continue
        if match(filter, s["name"], s["demangled"]):
            items.append(s)
    return page(items, offset, count)


@tool("listing")
def list_segments() -> list:
    """List all segments with ranges, permissions, class and bitness."""
    out = []
    for i in range(ida_segment.get_segm_qty()):
        s = ida_segment.getnseg(i)
        p = s.perm
        out.append(
            {
                "name": ida_segment.get_segm_name(s),
                "start": hx(s.start_ea),
                "end": hx(s.end_ea),
                "size": s.end_ea - s.start_ea,
                "class": ida_segment.get_segm_class(s),
                "perm": ("r" if p & 4 else "-") + ("w" if p & 2 else "-") + ("x" if p & 1 else "-"),
                "bits": {0: 16, 1: 32, 2: 64}.get(s.bitness, s.bitness),
            }
        )
    return out


@tool("listing")
def list_imports(filter: str = "", offset: int = 0, count: int = 500) -> dict:
    """List imported functions grouped by module (paged, filterable)."""
    items = []
    for i in range(ida_nalt.get_import_module_qty()):
        mod = ida_nalt.get_import_module_name(i) or f"module_{i}"

        def cb(ea, name, ordinal, _mod=mod):
            n = name or f"ord_{ordinal}"
            if match(filter, n, _mod):
                items.append({"addr": hx(ea), "name": n, "ordinal": ordinal or None, "module": _mod})
            return True

        ida_nalt.enum_import_names(i, cb)
    return page(items, offset, count)


@tool("listing")
def list_exports(filter: str = "", offset: int = 0, count: int = 500) -> dict:
    """List exported symbols / entry points (paged, filterable)."""
    items = []
    for _idx, ordinal, ea, name in idautils.Entries():
        if match(filter, name, demangled(name)):
            items.append({"addr": hx(ea), "name": name, "ordinal": ordinal, "demangled": demangled(name)})
    return page(items, offset, count)


_STRINGS_CACHE: dict = {}


@tool("listing")
def list_strings(filter: str = "", min_length: int = 4, offset: int = 0, count: int = 200, refresh: bool = False) -> dict:
    """List string literals found in the binary (paged). `filter` is substring or 're:<regex>'. Set refresh=true after defining new strings."""
    key = int(min_length)
    if refresh or _STRINGS_CACHE.get("key") != key:
        sc = idautils.Strings(default_setup=False)
        sc.setup(
            strtypes=[ida_nalt.STRTYPE_C, ida_nalt.STRTYPE_C_16, ida_nalt.STRTYPE_C_32],
            minlen=key,
            ignore_instructions=True,
        )
        rows = []
        for s in sc:
            try:
                txt = str(s)
            except Exception:
                continue
            rows.append({"addr": hx(s.ea), "length": s.length, "type": s.strtype, "string": txt})
        _STRINGS_CACHE.update(key=key, rows=rows)
    rows = [r for r in _STRINGS_CACHE["rows"] if match(filter, r["string"])]
    return page(rows, offset, count)


@tool("listing")
def list_names(filter: str = "", offset: int = 0, count: int = 500) -> dict:
    """List all named addresses (functions, data, labels), paged and filterable."""
    items = []
    for ea, name in idautils.Names():
        if match(filter, name, demangled(name)):
            items.append({"addr": hx(ea), "name": name, "demangled": demangled(name)})
    return page(items, offset, count)


@tool("listing")
def list_globals(filter: str = "", offset: int = 0, count: int = 500) -> dict:
    """List named data items (non-code globals) with their types, paged."""
    items = []
    for ea, name in idautils.Names():
        if ida_bytes.is_code(ida_bytes.get_flags(ea)):
            continue
        if not match(filter, name):
            continue
        t = idc.get_type(ea)
        items.append({"addr": hx(ea), "name": name, "type": t, "size": ida_bytes.get_item_size(ea)})
    return page(items, offset, count)


# ---------------------------------------------------------------- functions / code


@tool("code")
def get_function(addr: str) -> dict:
    """Details of the function containing `addr`: bounds, prototype, frame size, flags, comments, caller/callee counts."""
    f = func_of(addr)
    s = func_summary(f)
    s.update(
        {
            "prototype": idc.get_type(f.start_ea),
            "frame_size": idc.get_frame_size(f.start_ea),
            "comment": ida_funcs.get_func_cmt(f, False),
            "repeatable_comment": ida_funcs.get_func_cmt(f, True),
            "no_return": bool(f.flags & ida_funcs.FUNC_NORET),
            "callers": len(set(_callers(f.start_ea))),
            "callees": len(_callees(f)),
        }
    )
    return s


@tool("code")
def decompile(addr: str, with_addresses: bool = False) -> dict:
    """Hex-Rays pseudocode of the function containing `addr`. with_addresses=true prefixes each line with the first address it maps to."""
    cfunc = decompile_func(ea_of(addr))
    lines = []
    for i, sl in enumerate(cfunc.get_pseudocode()):
        text = ida_lines.tag_remove(sl.line)
        if with_addresses:
            ea = _line_ea(cfunc, sl.line)
            lines.append(f"/* {hx(ea) if ea is not None else '        '} */ {text}")
        else:
            lines.append(text)
    return {"addr": hx(cfunc.entry_ea), "name": ida_funcs.get_func_name(cfunc.entry_ea), "pseudocode": "\n".join(lines)}


def _line_ea(cfunc, tagged: str) -> Optional[int]:
    tag = ida_lines.COLOR_ON + chr(ida_lines.COLOR_ADDR)
    pos = 0
    while True:
        i = tagged.find(tag, pos)
        if i < 0:
            return None
        hexidx = tagged[i + 2 : i + 2 + ida_lines.COLOR_ADDR_SIZE]
        pos = i + 2
        try:
            idx = int(hexidx, 16)
            item = cfunc.treeitems.at(idx)
            if item is not None and item.ea != BADADDR:
                return item.ea
        except Exception:
            continue


@tool("code")
def disassemble(addr: str, count: int = 0) -> dict:
    """Disassembly. With count=0, the whole function containing `addr`; otherwise `count` instructions/items starting at `addr`."""
    ea = ea_of(addr)
    rows = []
    if count <= 0:
        f = func_of(ea)
        for item in idautils.FuncItems(f.start_ea):
            rows.append(_dis_row(item))
            if len(rows) >= 20000:
                break
        start = f.start_ea
    else:
        start = ea
        cur = ea
        for _ in range(min(int(count), 20000)):
            if cur == BADADDR or cur >= ida_ida.inf_get_max_ea():
                break
            rows.append(_dis_row(cur))
            cur = ida_bytes.next_head(cur, ida_ida.inf_get_max_ea())
    return {"start": hx(start), "lines": rows}


def _dis_row(ea: int) -> str:
    lbl = name_at(ea)
    prefix = f"{lbl}:\n" if lbl and ida_funcs.get_func(ea) and ida_funcs.get_func(ea).start_ea != ea else ""
    size = ida_bytes.get_item_size(ea)
    raw = ida_bytes.get_bytes(ea, min(size, 12)) or b""
    return f"{prefix}{ea:#x}  {raw.hex(' '):<36} {disasm_line(ea)}"


@tool("code")
def get_instruction(addr: str) -> dict:
    """Decode one instruction: mnemonic, size, bytes, and each operand's type/value/text."""
    ea = ea_of(addr)
    insn = ida_ua.insn_t()
    n = ida_ua.decode_insn(insn, ea)
    if n <= 0:
        raise ToolError(f"no instruction at {hx(ea)}")
    ops = []
    for i, op in enumerate(insn.ops):
        if op.type == ida_ua.o_void:
            break
        ops.append(
            {
                "index": i,
                "type": op.type,
                "text": ida_lines.tag_remove(ida_ua.print_operand(ea, i) or ""),
                "value": hx(op.value) if op.type == ida_ua.o_imm else None,
                "addr": hx(op.addr) if op.type in (ida_ua.o_mem, ida_ua.o_near, ida_ua.o_far, ida_ua.o_displ) else None,
                "reg": op.reg if op.type in (ida_ua.o_reg, ida_ua.o_phrase, ida_ua.o_displ) else None,
            }
        )
    return {
        "addr": hx(ea),
        "size": n,
        "mnemonic": insn.get_canon_mnem(),
        "text": disasm_line(ea),
        "bytes": (ida_bytes.get_bytes(ea, n) or b"").hex(),
        "operands": ops,
    }


@tool("code")
def get_basic_blocks(addr: str) -> list:
    """Control-flow graph of the function: basic blocks with ranges and successor/predecessor block starts."""
    f = func_of(addr)
    fc = ida_gdl.FlowChart(f, flags=ida_gdl.FC_PREDS)
    out = []
    for b in fc:
        out.append(
            {
                "id": b.id,
                "start": hx(b.start_ea),
                "end": hx(b.end_ea),
                "succs": [hx(s.start_ea) for s in b.succs()],
                "preds": [hx(p.start_ea) for p in b.preds()],
            }
        )
    return out


def _callers(fea: int) -> list[int]:
    out = []
    for x in idautils.XrefsTo(fea, 0):
        if not x.iscode:
            continue
        f = ida_funcs.get_func(x.frm)
        if f:
            out.append(f.start_ea)
    return out


def _callees(f) -> list[dict]:
    seen = {}
    for item in idautils.FuncItems(f.start_ea):
        for x in idautils.XrefsFrom(item, 0):
            if x.type not in (ida_xref.fl_CN, ida_xref.fl_CF):
                continue
            tgt = x.to
            tf = ida_funcs.get_func(tgt)
            key = tf.start_ea if tf else tgt
            seen.setdefault(key, {"addr": hx(key), "name": name_at(key), "call_sites": []})
            seen[key]["call_sites"].append(hx(item))
    return list(seen.values())


@tool("code")
def get_callers(addr: str) -> list:
    """Functions that call the function at `addr`, with call sites."""
    f = func_of(addr)
    res: dict[int, dict] = {}
    for x in idautils.XrefsTo(f.start_ea, 0):
        if not x.iscode:
            continue
        cf = ida_funcs.get_func(x.frm)
        key = cf.start_ea if cf else x.frm
        res.setdefault(key, {"addr": hx(key), "name": name_at(key), "call_sites": []})
        res[key]["call_sites"].append(hx(x.frm))
    return list(res.values())


@tool("code")
def get_callees(addr: str) -> list:
    """Functions/imports called by the function containing `addr`, with call sites."""
    return _callees(func_of(addr))


@tool("code")
def get_call_graph(addr: str, depth: int = 2, direction: str = "callees") -> dict:
    """Call graph around a function up to `depth` levels. direction: 'callees', 'callers' or 'both'."""
    root = func_of(addr).start_ea
    depth = max(1, min(int(depth), 6))
    nodes: dict[int, str] = {root: name_at(root)}
    edges: set = set()
    frontier = [root]
    for _ in range(depth):
        nxt = []
        for fea in frontier:
            f = ida_funcs.get_func(fea)
            if direction in ("callees", "both") and f:
                for c in _callees(f):
                    t = int(c["addr"], 16)
                    edges.add((fea, t))
                    if t not in nodes:
                        nodes[t] = c["name"]
                        nxt.append(t)
            if direction in ("callers", "both"):
                for c in set(_callers(fea)):
                    edges.add((c, fea))
                    if c not in nodes:
                        nodes[c] = name_at(c)
                        nxt.append(c)
        frontier = nxt
        if len(nodes) > 2000:
            break
    return {
        "root": hx(root),
        "nodes": [{"addr": hx(a), "name": n} for a, n in nodes.items()],
        "edges": [[hx(a), hx(b)] for a, b in sorted(edges)],
    }


# ---------------------------------------------------------------- xrefs / search


@tool("xrefs")
def get_xrefs_to(addr: str, limit: int = 500) -> list:
    """All cross-references TO `addr` (code and data), with the referencing function and instruction text."""
    ea = ea_of(addr)
    out = []
    for x in idautils.XrefsTo(ea, 0):
        f = ida_funcs.get_func(x.frm)
        out.append(
            {
                "from": hx(x.frm),
                "type": xref_type(x.type),
                "is_code": bool(x.iscode),
                "function": ida_funcs.get_func_name(f.start_ea) if f else None,
                "text": disasm_line(x.frm),
            }
        )
        if len(out) >= limit:
            break
    return out


@tool("xrefs")
def get_xrefs_from(addr: str) -> list:
    """All cross-references FROM the item at `addr`."""
    ea = ea_of(addr)
    return [
        {"to": hx(x.to), "type": xref_type(x.type), "is_code": bool(x.iscode), "name": name_at(x.to)}
        for x in idautils.XrefsFrom(ea, 0)
    ]


@tool("xrefs")
def get_struct_field_xrefs(struct_name: str, field_name: str) -> list:
    """Cross-references to a structure member (where the field is used)."""
    tif = ida_typeinf.tinfo_t()
    if not tif.get_named_type(None, struct_name):
        raise ToolError(f"no type named {struct_name}")
    udm = ida_typeinf.udm_t()
    udm.name = field_name
    idx = tif.find_udm(udm, ida_typeinf.STRMEM_NAME)
    if idx < 0:
        raise ToolError(f"{struct_name} has no field {field_name}")
    tid = tif.get_udm_tid(idx)
    return [{"from": hx(x.frm), "type": xref_type(x.type), "text": disasm_line(x.frm)} for x in idautils.XrefsTo(tid, 0)]


@tool("search")
def search_bytes(pattern: str, start: str = "", max_results: int = 100) -> list:
    """Search for a byte pattern like '48 8B ?? ?? 05' (?? = wildcard). Returns matching addresses."""
    s = ea_of(start) if start else ida_ida.inf_get_min_ea()
    end = ida_ida.inf_get_max_ea()
    out = []
    ea = s
    while len(out) < max_results:
        ea = ida_bytes.find_bytes(pattern, ea, range_end=end)
        if ea == BADADDR or ea is None:
            break
        f = ida_funcs.get_func(ea)
        out.append({"addr": hx(ea), "function": ida_funcs.get_func_name(f.start_ea) if f else None})
        ea += 1
    return out


@tool("search")
def search_text(text: str, max_results: int = 100, regex: bool = False) -> list:
    """Search the disassembly listing text (mnemonics, operands, comments, names) like Alt+T. Slow on big binaries; prefer list_strings/list_names first."""
    rx = re.compile(text if regex else re.escape(text), re.I)
    out = []
    for fea in idautils.Functions():
        for ea in idautils.FuncItems(fea):
            line = disasm_line(ea)
            if rx.search(line):
                out.append({"addr": hx(ea), "function": ida_funcs.get_func_name(fea), "text": line})
                if len(out) >= max_results:
                    return out
    return out


@tool("search")
def search_immediate(value: int, max_results: int = 100) -> list:
    """Find instructions using an immediate constant (e.g. a magic number or crypto constant)."""
    out = []
    v = int(value)
    for fea in idautils.Functions():
        for ea in idautils.FuncItems(fea):
            insn = ida_ua.insn_t()
            if ida_ua.decode_insn(insn, ea) <= 0:
                continue
            for op in insn.ops:
                if op.type == ida_ua.o_void:
                    break
                if op.type == ida_ua.o_imm and (op.value == v or op.value == (v & 0xFFFFFFFFFFFFFFFF)):
                    out.append({"addr": hx(ea), "function": ida_funcs.get_func_name(fea), "text": disasm_line(ea)})
                    break
            if len(out) >= max_results:
                return out
    return out


# ---------------------------------------------------------------- data


@tool("data")
def read_bytes(addr: str, size: int) -> dict:
    """Read raw bytes from the database (or live process memory while debugging). Max 1 MiB."""
    ea = ea_of(addr)
    size = max(1, min(int(size), 1 << 20))
    data = ida_bytes.get_bytes(ea, size)
    if data is None:
        raise ToolError(f"cannot read {size} bytes at {hx(ea)}")
    return {"addr": hx(ea), "size": len(data), "hex": data.hex()}


@tool("data")
def read_value(addr: str, kind: str = "qword") -> dict:
    """Read a scalar at `addr`. kind: byte, word, dword, qword, float, double, ptr, cstring, wstring."""
    ea = ea_of(addr)
    k = kind.lower()
    if k == "byte":
        v = ida_bytes.get_byte(ea)
    elif k == "word":
        v = ida_bytes.get_word(ea)
    elif k == "dword":
        v = ida_bytes.get_dword(ea)
    elif k == "qword":
        v = ida_bytes.get_qword(ea)
    elif k == "ptr":
        v = ida_bytes.get_qword(ea) if ida_ida.inf_is_64bit() else ida_bytes.get_dword(ea)
    elif k == "float":
        import struct

        return {"addr": hx(ea), "value": struct.unpack("<f", ida_bytes.get_bytes(ea, 4))[0]}
    elif k == "double":
        import struct

        return {"addr": hx(ea), "value": struct.unpack("<d", ida_bytes.get_bytes(ea, 8))[0]}
    elif k in ("cstring", "wstring"):
        st = ida_nalt.STRTYPE_C if k == "cstring" else ida_nalt.STRTYPE_C_16
        raw = ida_bytes.get_strlit_contents(ea, -1, st)
        return {"addr": hx(ea), "value": raw.decode("utf-8", "replace") if raw else None}
    else:
        raise ToolError("kind must be byte/word/dword/qword/ptr/float/double/cstring/wstring")
    return {"addr": hx(ea), "value": v, "hex": hx(v), "name_at_value": name_at(v) or None}


@tool("data")
def get_item_info(addr: str) -> dict:
    """What is at `addr`: code/data/unknown, item head and size, type, name, comments, segment, containing function."""
    ea = ea_of(addr)
    fl = ida_bytes.get_flags(ea)
    head = ida_bytes.get_item_head(ea)
    f = ida_funcs.get_func(ea)
    seg = ida_segment.getseg(ea)
    return {
        "addr": hx(ea),
        "head": hx(head),
        "size": ida_bytes.get_item_size(head),
        "kind": "code" if ida_bytes.is_code(fl) else "data" if ida_bytes.is_data(fl) else "unknown",
        "name": name_at(head),
        "type": idc.get_type(head),
        "text": disasm_line(head),
        "comment": ida_bytes.get_cmt(head, False),
        "repeatable_comment": ida_bytes.get_cmt(head, True),
        "function": ida_funcs.get_func_name(f.start_ea) if f else None,
        "segment": ida_segment.get_segm_name(seg) if seg else None,
        "file_offset": _file_offset(head),
    }


def _file_offset(ea: int) -> Optional[int]:
    off = ida_loader.get_fileregion_offset(ea)
    return off if off is not None and off >= 0 else None


@tool("data")
def address_to_file_offset(addr: str) -> dict:
    """Map a virtual address to its offset in the input file (and back via file_offset_to_address)."""
    ea = ea_of(addr)
    return {"addr": hx(ea), "file_offset": _file_offset(ea)}


@tool("data")
def file_offset_to_address(offset: int) -> dict:
    """Map an input-file offset to the virtual address it was loaded at."""
    ea = ida_loader.get_fileregion_ea(int(offset))
    return {"file_offset": int(offset), "addr": hx(ea) if ea != BADADDR else None}


# ---------------------------------------------------------------- editing: names & comments


@tool("edit", mutates=True)
def rename(addr: str, new_name: str) -> dict:
    """Rename a function, global, or label at `addr` (like pressing N). Empty name resets to default."""
    ea = ea_of(addr)
    flags = ida_name.SN_NOWARN | ida_name.SN_NOCHECK if new_name == "" else ida_name.SN_NOWARN | ida_name.SN_CHECK
    if not ida_name.set_name(ea, new_name, flags):
        raise ToolError(f"rename failed at {hx(ea)} (invalid or duplicate name '{new_name}')")
    return {"addr": hx(ea), "name": name_at(ea)}


@tool("edit", mutates=True)
def rename_many(renames: list) -> list:
    """Batch rename. `renames` is a list of {"addr": ..., "name": ...}. Returns per-item status."""
    out = []
    for r in renames:
        try:
            out.append({"ok": True, **rename(r["addr"], r["name"])})
        except Exception as e:
            out.append({"ok": False, "addr": r.get("addr"), "error": str(e)})
    return out


@tool("edit", mutates=True)
def set_comment(addr: str, comment: str, repeatable: bool = False) -> dict:
    """Set a disassembly comment at `addr` (';' or repeatable ':'). Empty comment removes it."""
    ea = ea_of(addr)
    if not ida_bytes.set_cmt(ea, comment, repeatable):
        raise ToolError(f"set_cmt failed at {hx(ea)}")
    return {"addr": hx(ea), "comment": comment}


@tool("edit", mutates=True)
def set_function_comment(addr: str, comment: str, repeatable: bool = False) -> dict:
    """Set the header comment of the function containing `addr`."""
    f = func_of(addr)
    ida_funcs.set_func_cmt(f, comment, repeatable)
    return {"addr": hx(f.start_ea), "comment": comment}


@tool("edit", mutates=True)
def set_decompiler_comment(addr: str, comment: str) -> dict:
    """Attach a comment to the pseudocode line for instruction `addr` (visible in the Hex-Rays view)."""
    hr = hexrays()
    ea = ea_of(addr)
    cfunc = decompile_func(ea)
    line_eas = sorted({x for x in (_line_ea(cfunc, sl.line) for sl in cfunc.get_pseudocode()) if x is not None})
    if line_eas and ea not in line_eas:
        # prologue / folded instructions have no line: use the next mapped line
        after = [x for x in line_eas if x >= ea]
        ea = after[0] if after else line_eas[-1]
    for itp in (hr.ITP_SEMI, hr.ITP_BLOCK1, hr.ITP_CURLY1, hr.ITP_COLON, hr.ITP_BRACE2):
        loc = hr.treeloc_t()
        loc.ea = ea
        loc.itp = itp
        cfunc.set_user_cmt(loc, comment)
        cfunc.save_user_cmts()
        cfunc.refresh_func_ctext()
        if not cfunc.has_orphan_cmts():
            _refresh_views()
            return {"addr": hx(ea), "comment": comment, "placement": int(itp)}
        cfunc.del_orphan_cmts()
        cfunc.save_user_cmts()
    raise ToolError(f"no pseudocode line maps to {hx(ea)}; use set_comment for disassembly")


# ---------------------------------------------------------------- editing: types


@tool("types", mutates=True)
def set_type(addr: str, c_declaration: str) -> dict:
    """Apply a C type/prototype to a function or global, e.g. 'int __fastcall parse(char *buf, size_t n)' or 'MY_STRUCT'."""
    ea = ea_of(addr)
    tif = parse_tinfo(c_declaration)
    if not ida_typeinf.apply_tinfo(ea, tif, ida_typeinf.TINFO_DEFINITE):
        raise ToolError(f"apply_tinfo failed at {hx(ea)}")
    _refresh_views()
    return {"addr": hx(ea), "type": idc.get_type(ea)}


@tool("types", mutates=True)
def declare_c_types(c_code: str) -> dict:
    """Add/replace local types from C source (structs, unions, enums, typedefs, prototypes). Like the Local Types 'Insert' dialog."""
    errors = ida_typeinf.parse_decls(None, c_code, None, ida_typeinf.HTI_DCL | ida_typeinf.HTI_PAKDEF)
    if errors:
        raise ToolError(f"{errors} error(s) parsing declarations; check syntax and that referenced types exist")
    return {"ok": True}


@tool("types")
def list_local_types(filter: str = "", offset: int = 0, count: int = 300) -> dict:
    """List types in the Local Types library (structs, enums, typedefs) with their kind and size."""
    til = ida_typeinf.get_idati()
    items = []
    for ordn in range(1, ida_typeinf.get_ordinal_limit(til)):
        tif = ida_typeinf.tinfo_t()
        if not tif.get_numbered_type(til, ordn):
            continue
        name = tif.get_type_name() or f"#{ordn}"
        if not match(filter, name):
            continue
        kind = "struct" if tif.is_struct() else "union" if tif.is_union() else "enum" if tif.is_enum() else "func" if tif.is_func() else "typedef"
        items.append({"ordinal": ordn, "name": name, "kind": kind, "size": tif.get_size() if tif.get_size() != BADADDR else None})
    return page(items, offset, count)


@tool("types")
def get_type_definition(name: str) -> dict:
    """C definition of a named local type, including member offsets for structs."""
    tif = ida_typeinf.tinfo_t()
    if not tif.get_named_type(None, name):
        raise ToolError(f"no type named {name}")
    text = tif._print(name, ida_typeinf.PRTYPE_MULTI | ida_typeinf.PRTYPE_TYPE | ida_typeinf.PRTYPE_SEMI | ida_typeinf.PRTYPE_DEF)
    members = []
    if tif.is_udt():
        udt = ida_typeinf.udt_type_data_t()
        tif.get_udt_details(udt)
        for m in udt:
            members.append({"name": m.name, "offset": m.offset // 8, "size": m.size // 8, "type": str(m.type)})
    return {"name": name, "definition": text, "size": tif.get_size(), "members": members}


@tool("types", mutates=True)
def delete_local_type(name: str) -> dict:
    """Delete a named type from Local Types."""
    if not ida_typeinf.del_named_type(None, name, ida_typeinf.NTF_TYPE):
        raise ToolError(f"cannot delete type {name}")
    return {"deleted": name}


@tool("types", mutates=True)
def load_type_library(name: str) -> dict:
    """Load a bundled .til type library by name (e.g. 'mssdk64_win10', 'ntapi64_win10', 'gnulnx_x64')."""
    r = ida_typeinf.add_til(name, ida_typeinf.ADDTIL_DEFAULT)
    if r == ida_typeinf.ADDTIL_FAILED:
        raise ToolError(f"failed to load til '{name}'")
    return {"loaded": name, "result": int(r)}


@tool("types", mutates=True)
def apply_flirt_signature(name: str) -> dict:
    """Apply a FLIRT signature file from IDA's sig/ folder (e.g. 'vc64rtf', 'pe'). Identifies library functions."""
    r = ida_funcs.plan_to_apply_idasgn(name)
    ida_auto.auto_wait()
    if r == 0:
        raise ToolError(f"cannot apply signature '{name}'")
    return {"applied": name}


# ---------------------------------------------------------------- decompiler variables


@tool("decompiler")
def list_local_variables(addr: str) -> list:
    """Local variables and arguments of the decompiled function: name, type, storage, is_arg."""
    cfunc = decompile_func(ea_of(addr))
    out = []
    for lv in cfunc.get_lvars():
        out.append(
            {
                "name": lv.name,
                "type": str(lv.type()),
                "is_arg": bool(lv.is_arg_var),
                "location": "stack" if lv.is_stk_var() else "reg" if lv.is_reg_var() else "other",
                "user_named": bool(lv.has_user_name),
            }
        )
    return out


@tool("decompiler", mutates=True)
def rename_local_variable(addr: str, old_name: str, new_name: str) -> dict:
    """Rename a local variable/argument in the decompiled function containing `addr`."""
    hr = hexrays()
    f = func_of(addr)
    cfunc = decompile_func(f.start_ea)
    lv = find_lvar(cfunc, old_name)
    info = hr.lvar_saved_info_t()
    info.ll = lv
    info.name = new_name
    if not hr.modify_user_lvar_info(f.start_ea, hr.MLI_NAME, info):
        raise ToolError("rename failed")
    _refresh_views()
    return {"function": hx(f.start_ea), "old": old_name, "new": new_name}


@tool("decompiler", mutates=True)
def set_local_variable_type(addr: str, variable: str, c_type: str) -> dict:
    """Change a local variable/argument's type in the decompiled function, e.g. c_type='MY_STRUCT *'."""
    hr = hexrays()
    f = func_of(addr)
    cfunc = decompile_func(f.start_ea)
    lv = find_lvar(cfunc, variable)
    tif = parse_tinfo(c_type)
    info = hr.lvar_saved_info_t()
    info.ll = lv
    info.type = tif
    if not hr.modify_user_lvar_info(f.start_ea, hr.MLI_TYPE, info):
        raise ToolError("retype failed")
    _refresh_views()
    return {"function": hx(f.start_ea), "variable": variable, "type": str(tif)}


# ---------------------------------------------------------------- editing: code/data layout


@tool("edit", mutates=True)
def create_function(addr: str, end: str = "") -> dict:
    """Create a function at `addr` (like pressing P). Optional explicit end address."""
    ea = ea_of(addr)
    e = ea_of(end) if end else BADADDR
    if not ida_funcs.add_func(ea, e):
        raise ToolError(f"add_func failed at {hx(ea)}")
    ida_auto.auto_wait()
    return func_summary(ida_funcs.get_func(ea))


@tool("edit", mutates=True)
def delete_function(addr: str) -> dict:
    """Delete the function containing `addr` (code stays, function boundary removed)."""
    f = func_of(addr)
    s = f.start_ea
    if not ida_funcs.del_func(s):
        raise ToolError("del_func failed")
    return {"deleted": hx(s)}


@tool("edit", mutates=True)
def set_function_bounds(addr: str, start: str, end: str) -> dict:
    """Change start/end of the function containing `addr`."""
    f = func_of(addr)
    ns, ne = ea_of(start), ea_of(end)
    if ns != f.start_ea and not ida_funcs.set_func_start(f.start_ea, ns):
        raise ToolError("set_func_start failed")
    if not ida_funcs.set_func_end(ns, ne):
        raise ToolError("set_func_end failed")
    return func_summary(ida_funcs.get_func(ns))


@tool("edit", mutates=True)
def make_code(addr: str) -> dict:
    """Convert bytes at `addr` to an instruction (like pressing C)."""
    ea = ea_of(addr)
    n = ida_ua.create_insn(ea)
    if n <= 0:
        raise ToolError(f"cannot create instruction at {hx(ea)}")
    ida_auto.auto_wait()
    return {"addr": hx(ea), "size": n, "text": disasm_line(ea)}


@tool("edit", mutates=True)
def make_data(addr: str, kind: str = "dword", count: int = 1) -> dict:
    """Define data at `addr` (like pressing D). kind: byte, word, dword, qword, float, double, ptr. count>1 makes an array."""
    ea = ea_of(addr)
    k = kind.lower()
    if k == "ptr":
        k = "qword" if ida_ida.inf_is_64bit() else "dword"
    sizes = {"byte": 1, "word": 2, "dword": 4, "qword": 8, "float": 4, "double": 8}
    makers = {
        "byte": ida_bytes.create_byte,
        "word": ida_bytes.create_word,
        "dword": ida_bytes.create_dword,
        "qword": ida_bytes.create_qword,
        "float": ida_bytes.create_float,
        "double": ida_bytes.create_double,
    }
    if k not in makers:
        raise ToolError("kind must be byte/word/dword/qword/float/double/ptr")
    total = sizes[k] * max(1, int(count))
    ida_bytes.del_items(ea, ida_bytes.DELIT_SIMPLE, total)
    if not makers[k](ea, total):
        raise ToolError(f"cannot create {kind}[{count}] at {hx(ea)}")
    return {"addr": hx(ea), "size": total, "text": disasm_line(ea)}


@tool("edit", mutates=True)
def make_string(addr: str, length: int = 0, wide: bool = False) -> dict:
    """Define a string literal at `addr` (like pressing A). length=0 auto-detects; wide=true for UTF-16."""
    ea = ea_of(addr)
    st = ida_nalt.STRTYPE_C_16 if wide else ida_nalt.STRTYPE_C
    if not ida_bytes.create_strlit(ea, int(length), st):
        raise ToolError(f"cannot create string at {hx(ea)}")
    raw = ida_bytes.get_strlit_contents(ea, -1, st)
    _STRINGS_CACHE.clear()
    return {"addr": hx(ea), "string": raw.decode("utf-8", "replace") if raw else None}


@tool("edit", mutates=True)
def undefine(addr: str, size: int = 1) -> dict:
    """Undefine items at `addr` for `size` bytes (like pressing U)."""
    ea = ea_of(addr)
    ok = ida_bytes.del_items(ea, ida_bytes.DELIT_SIMPLE, max(1, int(size)))
    return {"addr": hx(ea), "ok": bool(ok)}


@tool("edit", mutates=True)
def set_operand_format(addr: str, operand: int, format: str, enum_or_struct: str = "") -> dict:
    """Change how an operand is displayed. format: hex, dec, oct, bin, char, offset, enum, stroff, default."""
    ea = ea_of(addr)
    n = int(operand)
    fmt = format.lower()
    ok = True
    if fmt == "hex":
        ok = ida_bytes.op_hex(ea, n)
    elif fmt == "dec":
        ok = ida_bytes.op_dec(ea, n)
    elif fmt == "oct":
        ok = ida_bytes.op_oct(ea, n)
    elif fmt == "bin":
        ok = ida_bytes.op_bin(ea, n)
    elif fmt == "char":
        ok = ida_bytes.op_chr(ea, n)
    elif fmt == "offset":
        ok = idc.op_plain_offset(ea, n, 0)
    elif fmt == "enum":
        tif = ida_typeinf.tinfo_t()
        if not tif.get_named_type(None, enum_or_struct):
            raise ToolError(f"no enum {enum_or_struct}")
        ok = ida_bytes.op_enum(ea, n, tif.get_tid(), 0)
    elif fmt == "stroff":
        tif = ida_typeinf.tinfo_t()
        if not tif.get_named_type(None, enum_or_struct):
            raise ToolError(f"no struct {enum_or_struct}")
        ok = idc.op_stroff(ea, n, tif.get_tid(), 0)
    elif fmt == "default":
        ok = ida_bytes.clr_op_type(ea, n)
    else:
        raise ToolError("unknown format")
    if not ok:
        raise ToolError(f"could not set operand {n} at {hx(ea)} to {fmt}")
    return {"addr": hx(ea), "text": disasm_line(ea)}


# ---------------------------------------------------------------- patching


@tool("patch", mutates=True)
def patch_bytes(addr: str, hex_bytes: str) -> dict:
    """Patch database bytes at `addr` (e.g. '90 90' or '9090'). Original bytes are kept for revert/apply-to-file."""
    ea = ea_of(addr)
    data = bytes.fromhex(hex_bytes.replace(" ", ""))
    old = ida_bytes.get_bytes(ea, len(data))
    ida_bytes.patch_bytes(ea, data)
    _refresh_views()
    return {"addr": hx(ea), "old": old.hex() if old else None, "new": data.hex()}


@tool("patch", mutates=True)
def assemble(addr: str, instruction: str) -> dict:
    """Assemble one instruction (IDA's built-in assembler, x86/x64 only) and patch it at `addr`."""
    ea = ea_of(addr)
    ok, code = idautils.Assemble(ea, instruction)
    if not ok:
        raise ToolError(f"assembler error: {code}")
    old = ida_bytes.get_bytes(ea, len(code))
    ida_bytes.patch_bytes(ea, code)
    ida_ua.create_insn(ea)
    return {"addr": hx(ea), "old": old.hex() if old else None, "new": code.hex(), "text": disasm_line(ea)}


@tool("patch")
def list_patches(max_results: int = 1000) -> list:
    """List all patched bytes (address, original, patched, file offset)."""
    out = []

    def cb(ea, fpos, org, val):
        out.append({"addr": hx(ea), "file_offset": fpos if fpos >= 0 else None, "original": org, "patched": val})
        return 1 if len(out) >= max_results else 0

    ida_bytes.visit_patched_bytes(0, BADADDR, cb)
    return out


@tool("patch", mutates=True)
def revert_patches(start: str, end: str = "") -> dict:
    """Revert patched bytes in [start, end) to their original values (end defaults to start+1)."""
    s = ea_of(start)
    e = ea_of(end) if end else s + 1
    n = 0
    for ea in range(s, e):
        if ida_bytes.revert_byte(ea):
            n += 1
    return {"reverted": n}


@tool("patch")
def write_patched_file(output_path: str) -> dict:
    """Write a copy of the input file with all database patches applied to `output_path` (original file untouched)."""
    src = ida_nalt.get_input_file_path()
    with open(src, "rb") as fh:
        data = bytearray(fh.read())
    applied = 0
    skipped = 0

    def cb(ea, fpos, org, val):
        nonlocal applied, skipped
        if 0 <= fpos < len(data):
            data[fpos] = val & 0xFF
            applied += 1
        else:
            skipped += 1
        return 0

    ida_bytes.visit_patched_bytes(0, BADADDR, cb)
    with open(output_path, "wb") as fh:
        fh.write(data)
    return {"output_path": output_path, "bytes_applied": applied, "bytes_without_file_offset": skipped}


# ---------------------------------------------------------------- GUI interaction


def _refresh_views() -> None:
    if is_gui():
        try:
            ida_kernwin.refresh_idaview_anyway()
            w = ida_kernwin.get_current_widget()
            vu = None
            try:
                import ida_hexrays

                vu = ida_hexrays.get_widget_vdui(w) if w else None
            except Exception:
                vu = None
            if vu:
                vu.refresh_view(True)
        except Exception:
            pass


@tool("gui", gui_only=True)
def get_cursor() -> dict:
    """What the user is looking at in IDA: current address, function, selection range and active view."""
    ea = ida_kernwin.get_screen_ea()
    f = ida_funcs.get_func(ea)
    ok, s, e = ida_kernwin.read_range_selection(None)
    w = ida_kernwin.get_current_widget()
    return {
        "addr": hx(ea),
        "function": ida_funcs.get_func_name(f.start_ea) if f else None,
        "function_addr": hx(f.start_ea) if f else None,
        "selection": {"start": hx(s), "end": hx(e)} if ok else None,
        "view": ida_kernwin.get_widget_title(w) if w else None,
        "highlight": (ida_kernwin.get_highlight(ida_kernwin.get_current_viewer()) or [None])[0],
    }


@tool("gui", gui_only=True)
def jump_to(addr: str) -> dict:
    """Move the IDA view cursor to `addr` (like pressing G) so the user sees it."""
    ea = ea_of(addr)
    if not ida_kernwin.jumpto(ea):
        raise ToolError(f"cannot jump to {hx(ea)}")
    return {"addr": hx(ea)}


@tool("gui", gui_only=True)
def open_pseudocode(addr: str) -> dict:
    """Open (or focus) the Hex-Rays pseudocode window for the function at `addr`."""
    hr = hexrays()
    f = func_of(addr)
    hr.open_pseudocode(f.start_ea, hr.OPF_REUSE)
    return {"addr": hx(f.start_ea)}


@tool("gui", gui_only=True)
def refresh_views() -> dict:
    """Force IDA to redraw disassembly and pseudocode views."""
    _refresh_views()
    return {"ok": True}


@tool("gui", gui_only=True)
def show_message(text: str) -> dict:
    """Print a line to IDA's Output window (to leave notes for the user)."""
    ida_kernwin.msg(text.rstrip("\n") + "\n")
    return {"ok": True}


@tool("gui", gui_only=True, mutates=True)
def exit_ida(save: bool = True) -> dict:
    """Close this IDA window, saving the database first by default. Only do this when the user asked."""
    import ida_pro

    if save:
        ida_loader.save_database(ida_loader.get_path(ida_loader.PATH_TYPE_IDB), 0)
    import threading
    import time

    def later():
        # from a non-main thread, so it is queued and runs after the RPC reply is sent
        time.sleep(0.5)
        ida_kernwin.execute_sync(lambda: ida_pro.qexit(0), ida_kernwin.MFF_NOWAIT)

    threading.Thread(target=later, daemon=True).start()
    return {"exiting": True, "saved": save}


@tool("gui", gui_only=True)
def run_ui_action(action: str) -> dict:
    """Trigger any registered IDA UI action by name (e.g. 'OpenStrings', 'OpenFunctions', 'hx:GenerateMicrocode'). See list_ui_actions."""
    if not ida_kernwin.process_ui_action(action):
        raise ToolError(f"action '{action}' failed or does not exist")
    return {"ok": True, "action": action}


@tool("gui", gui_only=True)
def list_ui_actions(filter: str = "") -> list:
    """Names and labels of registered IDA UI actions (use with run_ui_action)."""
    out = []
    for name in ida_kernwin.get_registered_actions():
        label = ida_kernwin.get_action_label(name) or ""
        if match(filter, name, label):
            out.append({"name": name, "label": label})
    return out


# ---------------------------------------------------------------- local debugger


def _dbg_require():
    if not ida_dbg.is_debugger_on():
        raise ToolError("no active debug session; call dbg_start or dbg_attach first")


def _dbg_state(event_code: int | None = None) -> dict:
    st = ida_dbg.get_process_state()
    ip = None
    if st == ida_dbg.DSTATE_SUSP:
        try:
            ip = ida_dbg.get_ip_val()
        except Exception:
            ip = None
    return {
        "state": {ida_dbg.DSTATE_SUSP: "suspended", ida_dbg.DSTATE_RUN: "running", ida_dbg.DSTATE_NOTASK: "not_running"}.get(st, str(st)),
        "ip": hx(ip) if ip is not None else None,
        "at": disasm_line(ip) if ip is not None else None,
        "event": event_code,
    }


def _dbg_wait(timeout: float) -> dict:
    code = ida_dbg.wait_for_next_event(ida_dbg.WFNE_SUSP, int(timeout))
    return _dbg_state(code)


@tool("debugger", mutates=True)
def dbg_start(args: str = "", working_dir: str = "", stop_at_entry: bool = True, timeout: int = 30) -> dict:
    """Start the input binary under IDA's LOCAL debugger (runs it on this machine). Suspends at entry by default."""
    if not ida_dbg.dbg_is_loaded():
        name = "win32" if ida_loader.get_file_type_name().lower().find("pe") >= 0 or ida_loader.get_file_type_name().lower().find("windows") >= 0 else "linux"
        if not ida_dbg.load_debugger(name, False):
            raise ToolError(f"cannot load local debugger '{name}'")
    if stop_at_entry:
        ida_dbg.add_bpt(ida_ida.inf_get_start_ea(), 0, ida_idd.BPT_SOFT)
    r = ida_dbg.start_process(ida_nalt.get_input_file_path(), args, working_dir)
    if r != 1:
        raise ToolError(f"start_process returned {r}")
    return _dbg_wait(timeout)


@tool("debugger", mutates=True)
def dbg_attach(pid: int, timeout: int = 30) -> dict:
    """Attach IDA's local debugger to a running process by PID."""
    if not ida_dbg.dbg_is_loaded():
        ida_dbg.load_debugger("win32", False)
    r = ida_dbg.attach_process(int(pid), -1)
    if r != 1:
        raise ToolError(f"attach_process returned {r}")
    return _dbg_wait(timeout)


@tool("debugger", mutates=True)
def dbg_continue(timeout: int = 30) -> dict:
    """Resume the debuggee and wait (up to `timeout` s) until it suspends again (breakpoint, exception, exit)."""
    _dbg_require()
    ida_dbg.continue_process()
    return _dbg_wait(timeout)


@tool("debugger", mutates=True)
def dbg_step_into(timeout: int = 10) -> dict:
    """Single-step one instruction, entering calls (F7)."""
    _dbg_require()
    ida_dbg.step_into()
    return _dbg_wait(timeout)


@tool("debugger", mutates=True)
def dbg_step_over(timeout: int = 10) -> dict:
    """Step over one instruction (F8)."""
    _dbg_require()
    ida_dbg.step_over()
    return _dbg_wait(timeout)


@tool("debugger", mutates=True)
def dbg_step_out(timeout: int = 30) -> dict:
    """Run until the current function returns (Ctrl+F7)."""
    _dbg_require()
    ida_dbg.step_until_ret()
    return _dbg_wait(timeout)


@tool("debugger", mutates=True)
def dbg_run_to(addr: str, timeout: int = 30) -> dict:
    """Run until `addr` is reached (F4)."""
    _dbg_require()
    ida_dbg.run_to(ea_of(addr))
    return _dbg_wait(timeout)


@tool("debugger", mutates=True)
def dbg_suspend() -> dict:
    """Pause a running debuggee."""
    _dbg_require()
    ida_dbg.suspend_process()
    return _dbg_wait(5)


@tool("debugger", mutates=True)
def dbg_terminate() -> dict:
    """Kill the debuggee and end the debug session."""
    _dbg_require()
    ida_dbg.exit_process()
    ida_dbg.wait_for_next_event(ida_dbg.WFNE_ANY, 5)
    return _dbg_state()


@tool("debugger", mutates=True)
def dbg_detach() -> dict:
    """Detach from the debuggee, leaving it running."""
    _dbg_require()
    ida_dbg.detach_process()
    ida_dbg.wait_for_next_event(ida_dbg.WFNE_ANY, 5)
    return _dbg_state()


@tool("debugger")
def dbg_status() -> dict:
    """Debugger state: running/suspended, current instruction pointer, thread list."""
    if not ida_dbg.is_debugger_on():
        return {"state": "not_running"}
    st = _dbg_state()
    st["threads"] = [ida_dbg.getn_thread(i) for i in range(ida_dbg.get_thread_qty())]
    st["current_thread"] = ida_dbg.get_current_thread()
    return st


@tool("debugger", mutates=True)
def dbg_add_breakpoint(addr: str, condition: str = "", hardware: bool = False, size: int = 1, kind: str = "exec") -> dict:
    """Add a breakpoint. hardware=true for HW bp; kind for HW: exec, write, rdwr. `condition` is an IDC/Python expression."""
    ea = ea_of(addr)
    if hardware:
        t = {"exec": ida_idd.BPT_EXEC, "write": ida_idd.BPT_WRITE, "rdwr": ida_idd.BPT_RDWR}.get(kind, ida_idd.BPT_EXEC)
        ok = ida_dbg.add_bpt(ea, int(size), t)
    else:
        ok = ida_dbg.add_bpt(ea, 0, ida_idd.BPT_SOFT)
    if not ok and not ida_dbg.exist_bpt(ea):
        raise ToolError(f"cannot add breakpoint at {hx(ea)}")
    if condition:
        bpt = ida_dbg.bpt_t()
        if ida_dbg.get_bpt(ea, bpt):
            bpt.condition = condition
            ida_dbg.update_bpt(bpt)
    return {"addr": hx(ea), "ok": True}


@tool("debugger", mutates=True)
def dbg_delete_breakpoint(addr: str) -> dict:
    """Remove the breakpoint at `addr`."""
    ea = ea_of(addr)
    return {"addr": hx(ea), "deleted": bool(ida_dbg.del_bpt(ea))}


@tool("debugger")
def dbg_list_breakpoints() -> list:
    """All breakpoints with address, enabled state and condition."""
    out = []
    for i in range(ida_dbg.get_bpt_qty()):
        b = ida_dbg.bpt_t()
        if ida_dbg.getn_bpt(i, b):
            out.append({"addr": hx(b.ea), "enabled": bool(b.enabled()), "condition": b.condition or None, "type": b.type, "size": b.size})
    return out


@tool("debugger")
def dbg_get_registers() -> dict:
    """All register values of the current thread (debuggee must be suspended)."""
    _dbg_require()
    out = {}
    dbg = ida_idd.get_dbg() if hasattr(ida_idd, "get_dbg") else None
    names = []
    if dbg is not None:
        try:
            names = [dbg.regs(i).name for i in range(dbg.nregs)]
        except Exception:
            names = []
    if not names:
        names = (
            ["RAX", "RBX", "RCX", "RDX", "RSI", "RDI", "RBP", "RSP", "R8", "R9", "R10", "R11", "R12", "R13", "R14", "R15", "RIP", "EFL"]
            if ida_ida.inf_is_64bit()
            else ["EAX", "EBX", "ECX", "EDX", "ESI", "EDI", "EBP", "ESP", "EIP", "EFL"]
        )
    for n in names:
        try:
            v = ida_dbg.get_reg_val(n)
            out[n] = hx(v) if isinstance(v, int) else str(v)
        except Exception:
            continue
    return out


@tool("debugger", mutates=True)
def dbg_set_register(register: str, value: int) -> dict:
    """Set a register in the suspended debuggee."""
    _dbg_require()
    if not ida_dbg.set_reg_val(register, int(value)):
        raise ToolError(f"cannot set {register}")
    return {"register": register, "value": hx(int(value))}


@tool("debugger")
def dbg_read_memory(addr: str, size: int) -> dict:
    """Read live process memory (debuggee must be suspended)."""
    _dbg_require()
    ea = ea_of(addr)
    size = max(1, min(int(size), 1 << 20))
    data = ida_idd.dbg_read_memory(ea, size)
    if data is None:
        raise ToolError(f"cannot read memory at {hx(ea)}")
    return {"addr": hx(ea), "hex": data.hex()}


@tool("debugger", mutates=True)
def dbg_write_memory(addr: str, hex_bytes: str) -> dict:
    """Write live process memory (debuggee must be suspended)."""
    _dbg_require()
    ea = ea_of(addr)
    data = bytes.fromhex(hex_bytes.replace(" ", ""))
    n = ida_idd.dbg_write_memory(ea, data)
    return {"addr": hx(ea), "written": n}


@tool("debugger")
def dbg_stack_trace() -> list:
    """Call stack of the current thread."""
    _dbg_require()
    trace = ida_idd.call_stack_t()
    if not ida_dbg.collect_stack_trace(ida_dbg.get_current_thread(), trace):
        raise ToolError("could not collect stack trace")
    out = []
    for fr in trace:
        f = ida_funcs.get_func(fr.callea)
        out.append({"addr": hx(fr.callea), "function": ida_funcs.get_func_name(f.start_ea) if f else name_at(fr.callea), "sp": hx(fr.sp)})
    return out


# ---------------------------------------------------------------- escape hatch


_PY_GLOBALS: dict = {}


@tool("scripting", mutates=True)
def py_eval(code: str) -> dict:
    """Run arbitrary IDAPython in the IDA process (full SDK access: idaapi, idc, idautils, ida_*). Assign to `result` to return a value; print() output is captured. State persists between calls."""
    if not _PY_GLOBALS:
        import idaapi  # noqa: F401

        _PY_GLOBALS.update({"__name__": "__ida_mcp__"})
        exec("import idaapi, idc, idautils\nfrom ida_mcp import core as mcp", _PY_GLOBALS)
        for m in list(globals()):
            if m.startswith("ida_"):
                _PY_GLOBALS[m] = globals()[m]
    _PY_GLOBALS.pop("result", None)
    # Intentional: this is the documented "do anything" escape hatch. It is only
    # reachable through the 127.0.0.1 RPC server, which requires the per-instance
    # random token and refuses any request carrying a browser Origin header.
    out, err = io.StringIO(), io.StringIO()
    error = None
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            try:
                compiled = compile(code, "<mcp>", "eval")
                _PY_GLOBALS["result"] = eval(compiled, _PY_GLOBALS)
            except SyntaxError:
                exec(compile(code, "<mcp>", "exec"), _PY_GLOBALS)
        except Exception:
            error = traceback.format_exc(limit=10)
    result = _PY_GLOBALS.get("result")
    try:
        json.dumps(result)
    except TypeError:
        result = repr(result)
    _refresh_views()
    return {"result": result, "stdout": out.getvalue()[-200000:], "stderr": err.getvalue()[-50000:], "error": error}


@tool("database")
def list_tools() -> list:
    """Tools available in this IDA instance grouped by category (gui-only tools are hidden in headless mode)."""
    gui = is_gui()
    return [
        {"name": n, "category": e["category"], "mutates": e["mutates"]}
        for n, e in TOOLS.items()
        if gui or not e["gui_only"]
    ]
