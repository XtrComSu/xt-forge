"""Process instrumentation primitive (Linux, x86_64/arm64-agnostic): spawn a
child suspended at its very first instruction, read/write its memory, resume
it, and wait for its next stop or exit.

issues.md §4.2/§8 Phase 3 item 14: "spawn-suspended/write/resume/dump-at-
trigger, diff-before/after. Build once; #10 (rebuild-pe/iat-rebuild), #11
(patch-run), and future `re vm` guest control all become thin clients of it
instead of three more bespoke implementations." This module is that primitive;
`re patch-run` (`patchrun.py`) is the first of those thin clients.

Built on ptrace(2) PTRACE_TRACEME in the child (so the parent is the tracer
without a separate PTRACE_ATTACH race) and `/proc/<pid>/mem` for memory access
(valid for a tracer against its own tracee, and avoids ptrace's PEEKDATA/
POKEDATA word-at-a-time dance). Linux-only by construction — there is no
portable equivalent of either primitive.
"""
from __future__ import annotations

import ctypes
import ctypes.util
import os
import signal
import time
from pathlib import Path
from typing import Any

_PTRACE_TRACEME = 0
_PTRACE_CONT = 7
_PTRACE_SINGLESTEP = 9
_PTRACE_GETREGS = 12
_PTRACE_DETACH = 17

# x86_64 struct user_regs_struct (sys/user.h): 27 unsigned long fields, in this
# exact order — PTRACE_GETREGS has no other way to describe its layout.
_REGS_FIELDS = (
    "r15", "r14", "r13", "r12", "rbp", "rbx", "r11", "r10", "r9", "r8",
    "rax", "rcx", "rdx", "rsi", "rdi", "orig_rax", "rip", "cs", "eflags",
    "rsp", "ss", "fs_base", "gs_base", "ds", "es", "fs", "gs",
)

_libc_name = ctypes.util.find_library("c") or "libc.so.6"
_libc = ctypes.CDLL(_libc_name, use_errno=True)
_libc.ptrace.restype = ctypes.c_long
_libc.ptrace.argtypes = [ctypes.c_long, ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p]


def _ptrace(request: int, pid: int, addr: int = 0, data: int = 0) -> int:
    ctypes.set_errno(0)
    result = _libc.ptrace(request, pid, addr, data)
    if result == -1:
        err = ctypes.get_errno()
        if err:
            raise OSError(err, os.strerror(err))
    return result


def spawn_suspended(argv: list[str]) -> dict[str, Any]:
    """Fork+exec `argv`; the child calls PTRACE_TRACEME before execve, which
    delivers it a SIGTRAP stop at the new image's entry point before a single
    instruction of it runs. Returns with the child paused there."""
    if not argv:
        return {"ok": False, "error": "argv must be non-empty"}
    pid = os.fork()
    if pid == 0:
        try:
            _ptrace(_PTRACE_TRACEME, 0)
            os.execvp(argv[0], argv)
        except Exception:
            pass
        os._exit(127)  # execvp failed; the parent's waitpid below reports this

    _, status = os.waitpid(pid, 0)
    if not os.WIFSTOPPED(status):
        reason = (f"exited with {os.WEXITSTATUS(status)}" if os.WIFEXITED(status)
                  else f"status={status}")
        return {"ok": False, "error": f"child did not stop at entry: {reason}", "pid": pid}
    return {"ok": True, "pid": pid, "stop_signal": os.WSTOPSIG(status)}


def memory_maps(pid: int) -> list[dict[str, Any]]:
    """Parse `/proc/<pid>/maps` — the module-base lookup a raw RVA needs
    before it can be turned into an absolute address in the live process."""
    regions: list[dict[str, Any]] = []
    with open(f"/proc/{pid}/maps", "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            parts = line.split(None, 5)
            if len(parts) < 5:
                continue
            addr_range, perms, offset, _dev, _inode = parts[:5]
            path = parts[5].strip() if len(parts) > 5 else ""
            lo_s, hi_s = addr_range.split("-")
            regions.append({
                "start": int(lo_s, 16), "end": int(hi_s, 16),
                "perms": perms, "offset": int(offset, 16), "path": path,
            })
    return regions


def module_base(pid: int, name_contains: str) -> int | None:
    """The lowest mapped address of the first region whose path contains
    `name_contains` — the executable's own load base when called with its
    basename, right after `spawn_suspended`."""
    hits = [r["start"] for r in memory_maps(pid) if name_contains in r["path"]]
    return min(hits) if hits else None


def read_memory(pid: int, address: int, length: int) -> bytes:
    with open(f"/proc/{pid}/mem", "rb") as f:
        f.seek(address)
        return f.read(length)


def write_memory(pid: int, address: int, data: bytes) -> int:
    with open(f"/proc/{pid}/mem", "wb") as f:
        f.seek(address)
        return f.write(data)


def resume(pid: int, sig: int = 0) -> dict[str, Any]:
    _ptrace(_PTRACE_CONT, pid, 0, sig)
    return {"ok": True, "pid": pid, "resumed": True}


def get_regs(pid: int) -> dict[str, int]:
    """x86_64 general-purpose registers of a ptrace-stopped tracee."""
    buf = (ctypes.c_ulong * len(_REGS_FIELDS))()
    _ptrace(_PTRACE_GETREGS, pid, 0, ctypes.addressof(buf))
    return dict(zip(_REGS_FIELDS, buf))


def single_step(pid: int) -> dict[str, Any]:
    """Execute exactly one instruction, then wait for the resulting stop."""
    _ptrace(_PTRACE_SINGLESTEP, pid, 0, 0)
    return wait_stop(pid)


def wait_stop(pid: int) -> dict[str, Any]:
    """Block until the next ptrace stop, exit, or signal death."""
    _, status = os.waitpid(pid, 0)
    if os.WIFEXITED(status):
        return {"ok": True, "pid": pid, "state": "exited", "exit_code": os.WEXITSTATUS(status)}
    if os.WIFSIGNALED(status):
        return {"ok": True, "pid": pid, "state": "killed", "signal": os.WTERMSIG(status)}
    if os.WIFSTOPPED(status):
        return {"ok": True, "pid": pid, "state": "stopped", "stop_signal": os.WSTOPSIG(status)}
    return {"ok": False, "pid": pid, "error": f"unrecognised wait status {status}"}


def pause_running(pid: int) -> dict[str, Any]:
    """Re-stop an already-resumed tracee (the `--when after-window` case): a
    SIGSTOP to a traced process always surfaces as a ptrace stop, not an
    untraceable group-stop, because a tracer is attached."""
    os.kill(pid, signal.SIGSTOP)
    return wait_stop(pid)


def detach(pid: int, sig: int = 0) -> dict[str, Any]:
    _ptrace(_PTRACE_DETACH, pid, 0, sig)
    return {"ok": True, "pid": pid, "detached": True}


def kill_target(pid: int, sig: int = signal.SIGKILL) -> dict[str, Any]:
    try:
        os.kill(pid, sig)
    except ProcessLookupError:
        pass
    return {"ok": True, "pid": pid, "killed": True}


def dump_region(pid: int, address: int, length: int, *, out_path: str | Path | None = None) -> dict[str, Any]:
    """Dump-at-trigger (§4.2): read a live region and optionally persist it,
    for a before/after diff via `re diff-image`."""
    try:
        data = read_memory(pid, address, length)
    except OSError as exc:
        return {"ok": False, "error": str(exc)}
    if out_path:
        Path(out_path).write_bytes(data)
    return {"ok": True, "pid": pid, "address": hex(address), "length": len(data),
           "out_path": str(out_path) if out_path else None}
