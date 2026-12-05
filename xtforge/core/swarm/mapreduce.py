"""Map-reduce binary decompiler and structural analysis farm."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from ..re import native as renative
from ..re.analysis import build_cfg
from .worker import SwarmPool

#: Minimum function count below which a symbol-table-only sweep is treated as
#: degenerate (stripped/packed binary) and the deep structural scanners are
#: tried instead. See issues.md §1 "swarm map returns one function for every
#: binary" and §6.2's acceptance bound.
_DEGENERATE_THRESHOLD = 2


def _analyze_one_function(target: Path, fn_name: str, rva: int | None) -> dict[str, Any]:
    """Map worker: inspect control flow and traits of a single function."""
    cfg = build_cfg(target, symbol=fn_name, rva=rva, max_instructions=50)
    blocks = cfg.get("blocks", [])
    edges = cfg.get("edges", [])
    b_count = len(blocks)
    e_count = len(edges)
    complexity = max(1, e_count - b_count + 2) if b_count else 1

    return {
        "name": fn_name,
        "rva": rva,  # int, not hex(): a string here breaks every caller doing hex(rva)
        "blocks": b_count,
        "edges": e_count,
        "complexity": complexity,
    }


def _targets_from_symbols(canon: Path) -> list[tuple[str, int | None]]:
    """Exported/visible symbol table — works on unstripped binaries only."""
    sym_res = renative.get_symbols(canon, limit=2000)
    targets: list[tuple[str, int | None]] = []
    for s in sym_res.get("symbols", []):
        name = s.get("name")
        rva_val = s.get("rva") or s.get("value")
        rva_int = int(rva_val, 16) if isinstance(rva_val, str) and rva_val.startswith("0x") else (
            rva_val if isinstance(rva_val, int) else None)
        if name:
            targets.append((name, rva_int))
    return targets


def _targets_from_pdata(canon: Path) -> list[tuple[str, int | None]]:
    """PE `.pdata` RUNTIME_FUNCTION table — survives stripping, works on packed/Go/MSVC PEs."""
    from ..re.pe_deep import inspect_pe_deep
    res = inspect_pe_deep(canon, func_limit=5000)
    if not res.get("ok"):
        return []
    targets: list[tuple[str, int | None]] = []
    for entry in res.get("pdata_functions", []):
        begin = entry.get("begin_rva")
        rva_int = int(begin, 16) if isinstance(begin, str) else None
        if rva_int:
            targets.append((f"fn_{begin}", rva_int))
    return targets


def _targets_from_eh_frame(canon: Path) -> list[tuple[str, int | None]]:
    """ELF `.eh_frame`/`.eh_frame_hdr` FDE table — survives `e_shnum == 0` stripping."""
    from ..re.elf_deep import inspect_elf_deep_v2
    res = inspect_elf_deep_v2(canon, fde_limit=5000)
    if not res.get("eh_frame_fdes"):
        return []
    targets: list[tuple[str, int | None]] = []
    for entry in res.get("eh_frame_fdes", []):
        func_va = entry.get("func_va")
        rva_int = int(func_va, 16) if isinstance(func_va, str) else None
        if rva_int:
            targets.append((f"fn_{func_va}", rva_int))
    return targets


def _discover_function_targets(canon: Path) -> tuple[list[tuple[str, int | None]], str]:
    """Pick the richest function-discovery source available, in order of reliability.

    Returns (targets, source_name) so callers/tests can see *why* a given sweep
    found what it found instead of silently degenerating to one fake function.
    """
    with open(canon, "rb") as fh:
        magic = fh.read(4)

    deep_targets: list[tuple[str, int | None]] = []
    if magic[:2] == b"MZ":
        deep_targets = _targets_from_pdata(canon)
        deep_source = "pe_pdata"
    elif magic == b"\x7fELF":
        deep_targets = _targets_from_eh_frame(canon)
        deep_source = "elf_eh_frame"
    else:
        deep_source = "none"

    if len(deep_targets) >= _DEGENERATE_THRESHOLD:
        return deep_targets, deep_source

    sym_targets = _targets_from_symbols(canon)
    # Prefer whichever source found more — a stripped binary with a handful of
    # exports but a rich .pdata table should still use .pdata.
    if len(sym_targets) >= len(deep_targets) and sym_targets:
        return sym_targets, "symbols"
    if deep_targets:
        return deep_targets, deep_source

    # Last resort: single entry point, same as before this fix — but now the
    # result is still honest about function_count instead of masquerading as
    # a real sweep.
    info = renative.get_info(canon)
    ep = info.get("entry_point")
    rva_int = int(ep, 16) if isinstance(ep, str) and ep.startswith("0x") else None
    return [("entry_point", rva_int)], "entry_point_fallback"


def map_functions(target: str | Path, workers: int = 8) -> dict[str, Any]:
    """Map-reduce analysis across all functions in a binary using a worker swarm."""
    canon = renative.guard.read_guard(target)
    if not canon.is_file():
        return {"ok": False, "err": "target is not a file"}

    fn_targets, source = _discover_function_targets(canon)

    pool = SwarmPool(workers=workers)
    tasks = [
        (lambda fn=name, r=rva: _analyze_one_function(canon, fn, r))
        for name, rva in fn_targets
    ]

    results = pool.run_all(tasks)
    mapped_functions = [r["result"] for r in results if r["ok"] and r.get("result")]

    # Reducer: aggregate metrics and categorization
    total_complexity = sum(f["complexity"] for f in mapped_functions)
    avg_complexity = round(total_complexity / max(1, len(mapped_functions)), 2)
    hot_functions = sorted(mapped_functions, key=lambda f: -f["complexity"])[:10]

    return {
        "ok": True,
        "path": str(canon),
        "function_count": len(mapped_functions),
        "function_source": source,
        "average_complexity": avg_complexity,
        "hottest_functions": hot_functions,
        "functions": mapped_functions,
    }
