"""`re patch-run` — spawn a target suspended, patch its memory, resume it.

issues.md §2 item 6 / §8 Phase 2 item 11: generalizes the one-off `VNSDirect.exe`
(Win32, suspended + delayed patch) built during the campaign into a thin client
of the process-instrumentation primitive in `procinst.py`.

Patch addresses are given relative to the target's own load base (an RVA), not
as absolute addresses — the live base is resolved from `/proc/<pid>/maps` after
spawn, so the same patch file works across ASLR-randomized runs.
"""
from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from . import procinst


def _load_patches(patch_file: str | Path) -> list[dict[str, Any]]:
    doc = json.loads(Path(patch_file).read_text(encoding="utf-8"))
    patches = doc["patches"] if isinstance(doc, dict) else doc
    if not isinstance(patches, list):
        raise ValueError("patch file must contain a list of {rva, bytes} objects")
    return patches


def _apply(pid: int, base: int, patches: list[dict[str, Any]]) -> list[dict[str, Any]]:
    applied = []
    for entry in patches:
        rva = int(entry["rva"], 0) if isinstance(entry["rva"], str) else int(entry["rva"])
        data = bytes.fromhex(entry["bytes"]) if isinstance(entry["bytes"], str) else bytes(entry["bytes"])
        procinst.write_memory(pid, base + rva, data)
        applied.append({"rva": hex(rva), "address": hex(base + rva), "length": len(data)})
    return applied


def patch_run(argv: list[str], patch_file: str | Path, *,
             when: str = "suspended", window_s: float = 1.0,
             module_hint: str | None = None, detach_after: bool = True) -> dict[str, Any]:
    """Spawn `argv` suspended, resolve its load base, apply RVA-relative patches
    from `patch_file`, then either leave it suspended (`when="suspended"`) or run
    it for `window_s` seconds and re-pause to patch mid-run (`when="after-window"`)
    before resuming for good."""
    if when not in ("suspended", "after-window"):
        return {"ok": False, "error": f"unknown --when value: {when} (expected suspended|after-window)"}

    try:
        patches = _load_patches(patch_file)
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        return {"ok": False, "error": f"bad patch file: {exc}"}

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

        if when == "after-window":
            procinst.resume(pid)
            time.sleep(window_s)
            stop = procinst.pause_running(pid)
            if not stop["ok"] or stop.get("state") != "stopped":
                return {"ok": False, "pid": pid, "error": f"target did not stay alive for the "
                                                           f"patch window: {stop}"}

        applied = _apply(pid, base, patches)
        # PTRACE_DETACH resumes a stopped tracee and drops the tracer relationship in
        # one call; calling PTRACE_CONT first and PTRACE_DETACH after fails with ESRCH,
        # because most ptrace requests (including DETACH) require the tracee to still
        # be ptrace-stopped, and CONT ends that stop.
        if detach_after:
            procinst.detach(pid)
        else:
            procinst.resume(pid)

        return {
            "ok": True, "pid": pid, "argv": argv, "when": when,
            "base": hex(base), "patches_applied": applied, "detached": bool(detach_after),
        }
    except Exception as exc:
        procinst.kill_target(pid)
        procinst.wait_stop(pid)
        return {"ok": False, "pid": pid, "error": str(exc)}
