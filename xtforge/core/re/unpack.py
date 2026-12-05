"""`re unpack` — universal unpacking harness (issues.md §4.1, §8 Phase 3 item
16): declarative OEP-find -> dump -> rebuild-pe -> (optional) iat-rebuild,
with packer-specific decrypt steps as plugins. Built entirely on primitives
already landed for items 10/14 (`procinst.py`, `rebuildpe.py`), as issues.md's
own scoping note for this item requires.

The default, packer-agnostic OEP finder is the classic "ESP trick": a packer
stub typically pushes registers, decrypts the real payload, pops those same
registers back (restoring RSP to its value at entry), then jumps to the
original entry point. Single-stepping and watching RSP dip below its entry
value and then return to it catches that restore point without any
packer-specific knowledge — a heuristic, not ground truth, same as
`guards.py`'s byte-sweep.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any, Callable

from . import procinst
from .rebuildpe import iat_rebuild, rebuild_pe

PackerPlugin = Callable[[int], dict[str, Any]]
_PLUGINS: dict[str, PackerPlugin] = {}


def register_plugin(name: str, pre_oep_hook: PackerPlugin) -> None:
    """Register a packer-specific step run after spawn, before OEP-finding.

    `pre_oep_hook(pid) -> {"ok": bool, ...}` — e.g. forcing a decrypt routine
    to run, or stepping past a known anti-debug check. Absent a plugin, the
    harness falls straight to the generic ESP-trick OEP finder.
    """
    _PLUGINS[name] = pre_oep_hook


def find_oep_esp_trick(pid: int, *, max_steps: int = 200_000) -> dict[str, Any]:
    """Single-step from the current stop until RSP dips below its starting
    value and returns to it — the point right after a packer stub's register
    restore, where the very next instruction is almost always the jump to OEP.
    """
    entry = procinst.get_regs(pid)
    entry_rsp = entry["rsp"]
    dipped = False
    for i in range(max_steps):
        step = procinst.single_step(pid)
        if step.get("state") != "stopped":
            return {"ok": False, "error": f"target stopped being steppable: {step}", "steps": i}
        regs = procinst.get_regs(pid)
        if regs["rsp"] < entry_rsp:
            dipped = True
        elif dipped and regs["rsp"] >= entry_rsp:
            # One more step executes whatever instruction sits at the restore
            # point (typically the jump to OEP); RIP afterward is the candidate.
            after = procinst.single_step(pid)
            if after.get("state") != "stopped":
                return {"ok": False, "error": f"target did not survive the OEP jump: {after}",
                        "steps": i + 1}
            oep_regs = procinst.get_regs(pid)
            return {"ok": True, "oep": hex(oep_regs["rip"]), "steps": i + 1,
                    "note": "heuristic (ESP-trick), not ground truth — verify against "
                            "known-unpacked behaviour before trusting the dump"}
    return {"ok": False, "error": f"RSP never returned to its entry value within {max_steps} steps"}


def unpack(argv: list[str], out_pe_path: str | Path, *, plugin: str | None = None,
          module_hint: str | None = None, max_steps: int = 200_000,
          iat_rva: int | None = None, resolved: dict[str, str] | None = None) -> dict[str, Any]:
    """Run the full declarative pipeline: spawn suspended, optionally run a
    packer plugin's pre-OEP hook, find OEP, dump the live image, rebuild a
    loadable PE from it, and (if `iat_rva`/`resolved` are given) rebuild its
    import table too. Validates the result by re-parsing it, per issues.md's
    §6 acceptance bar — never just writing bytes and assuming correctness.
    """
    spawn = procinst.spawn_suspended(argv)
    if not spawn["ok"]:
        return spawn
    pid = spawn["pid"]

    try:
        hint = module_hint or Path(argv[0]).name
        base = procinst.module_base(pid, hint)
        if base is None:
            return {"ok": False, "pid": pid, "error": f"could not resolve load base "
                                                        f"for module hint {hint!r} in /proc/{pid}/maps"}

        if plugin:
            hook = _PLUGINS.get(plugin)
            if hook is None:
                return {"ok": False, "pid": pid, "error": f"unknown packer plugin: {plugin!r} "
                                                           f"(registered: {sorted(_PLUGINS)})"}
            pre = hook(pid)
            if not pre.get("ok"):
                return {"ok": False, "pid": pid, "error": f"plugin {plugin!r} pre-OEP hook failed: {pre}"}

        oep = find_oep_esp_trick(pid, max_steps=max_steps)
        if not oep["ok"]:
            return {"ok": False, "pid": pid, "error": f"OEP-find failed: {oep}"}

        maps = procinst.memory_maps(pid)
        region = next((r for r in maps if r["start"] == base), None)
        if region is None:
            return {"ok": False, "pid": pid, "error": f"lost track of the module's own "
                                                       f"mapping at base {hex(base)}"}
        image_end = max(r["end"] for r in maps if r["path"] == region["path"])
        length = image_end - base

        dump_path = Path(out_pe_path).with_suffix(".rawdump.tmp")
        dumped = procinst.dump_region(pid, base, length, out_path=dump_path)
        if not dumped["ok"]:
            return dumped

        entry_rva = int(oep["oep"], 16) - base
        try:
            rebuilt = rebuild_pe(dump_path, base, out_pe_path, entry_rva=entry_rva)
        finally:
            dump_path.unlink(missing_ok=True)
        if not rebuilt["ok"]:
            return rebuilt
        rebuilt["oep"] = oep["oep"]
        rebuilt["oep_note"] = oep["note"]

        if iat_rva is not None and resolved:
            rebuilt = iat_rebuild(out_pe_path, out_pe_path, iat_rva=iat_rva, resolved=resolved)
            rebuilt["oep"] = oep["oep"]

        return rebuilt
    finally:
        procinst.kill_target(pid)
        procinst.wait_stop(pid)
