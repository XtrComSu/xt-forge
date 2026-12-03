"""Read-only live process bridge (`xtforge live maps|read|threads|fd`).

Eliminates blind dereferences and thread-affinity / unlinked-socket mysteries
by validating `/proc/<pid>/maps`, `process_vm_readv`, `/proc/<pid>/task/*/wchan`,
and socket/fd inode identity safely.
"""
from __future__ import annotations

import ctypes
import os
from pathlib import Path
from typing import Any


class _Iovec(ctypes.Structure):
    _fields_ = [("iov_base", ctypes.c_void_p), ("iov_len", ctypes.c_size_t)]


def live_maps(pid: int, *, addr: int | None = None) -> dict[str, Any]:
    """Inspect `/proc/<pid>/maps` and optionally check if `addr` is mapped."""
    maps_path = Path(f"/proc/{pid}/maps")
    if not maps_path.is_file():
        return {"ok": False, "error": f"process_not_found: {pid}"}

    regions: list[dict[str, Any]] = []
    matched: dict[str, Any] | None = None
    for line in maps_path.read_text(encoding="utf-8", errors="replace").splitlines():
        parts = line.split(None, 5)
        if not parts:
            continue
        rng = parts[0].split("-")
        start, end = int(rng[0], 16), int(rng[1], 16)
        perms = parts[1] if len(parts) > 1 else ""
        pathname = parts[5] if len(parts) > 5 else ""
        reg = {"start": hex(start), "end": hex(end), "perms": perms, "path": pathname}
        if addr is not None and start <= addr < end:
            matched = reg
            break
        if addr is None and len(regions) < 100:
            regions.append(reg)

    if addr is not None:
        return {
            "ok": True,
            "pid": pid,
            "addr": hex(addr),
            "mapped": matched is not None,
            "readable": bool(matched and "r" in matched["perms"]),
            "region": matched,
        }
    return {"ok": True, "pid": pid, "regions": regions}


def live_read(pid: int, addr: int, length: int = 8) -> dict[str, Any]:
    """Safely read `length` bytes from `pid` at `addr` after verifying `live_maps`."""
    check = live_maps(pid, addr=addr)
    if not check.get("ok"):
        return check
    if not check.get("mapped") or not check.get("readable"):
        return {"ok": False, "pid": pid, "addr": hex(addr), "mapped": check.get("mapped"), "error": "unmapped_or_unreadable"}

    length = max(1, min(length, 4096))
    libc = ctypes.CDLL("libc.so.6", use_errno=True)
    buf = (ctypes.c_ubyte * length)()
    local = _Iovec(ctypes.cast(buf, ctypes.c_void_p).value, length)
    remote = _Iovec(addr, length)
    nread = libc.process_vm_readv(pid, ctypes.byref(local), 1, ctypes.byref(remote), 1, 0)
    if nread < 0:
        err = ctypes.get_errno()
        return {"ok": False, "pid": pid, "addr": hex(addr), "error": f"process_vm_readv_errno_{err}"}
    return {"ok": True, "pid": pid, "addr": hex(addr), "length": int(nread), "hex": bytes(buf[:nread]).hex()}


def live_threads(pid: int, *, limit: int = 64) -> dict[str, Any]:
    """List threads, `wchan`, and kernel stack summaries for `pid`."""
    task_dir = Path(f"/proc/{pid}/task")
    if not task_dir.is_dir():
        return {"ok": False, "error": f"process_not_found: {pid}"}
    threads: list[dict[str, str]] = []
    for tdir in sorted(task_dir.iterdir())[:limit]:
        tid = tdir.name
        comm = ""
        wchan = ""
        try:
            comm = (tdir / "comm").read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            pass
        try:
            wchan = (tdir / "wchan").read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            pass
        threads.append({"tid": tid, "comm": comm, "wchan": wchan})
    return {"ok": True, "pid": pid, "count": len(threads), "threads": threads}


def live_fd(pid: int, target_path: str | Path) -> dict[str, Any]:
    """Check whether any open FD in `pid` matches `(st_dev, st_ino)` of `target_path`."""
    fd_dir = Path(f"/proc/{pid}/fd")
    if not fd_dir.is_dir():
        return {"ok": False, "error": f"process_not_found: {pid}"}
    p = Path(target_path)
    if not p.exists():
        return {"ok": False, "error": "path_missing", "path": str(p)}
    st = os.stat(p)
    target_id = (st.st_dev, st.st_ino)
    matches: list[dict[str, Any]] = []
    for fd_entry in fd_dir.iterdir():
        try:
            fst = os.stat(fd_entry)
            if (fst.st_dev, fst.st_ino) == target_id:
                matches.append({"fd": fd_entry.name, "link": os.readlink(fd_entry)})
        except OSError:
            continue
    return {
        "ok": True,
        "pid": pid,
        "path": str(p),
        "inode": st.st_ino,
        "owned_by_pid": len(matches) > 0,
        "matches": matches,
    }
