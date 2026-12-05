"""`re lab` — lab-as-service (issues.md §4.8, §8 Phase 3 item 18, second half):
an ephemeral guest filesystem with snapshot, rollback, and a typed automation
API, so a dropped sample's writes (dumped config, decrypted blobs, logs) can
be observed and discarded without ever touching the real extraction
directory. Honestly Linux-only and honestly *not* a full OS-level guest —
building an ephemeral *Windows* guest, or a full isolated kernel/process view
rather than a filesystem view, needs a VM or container runtime (QEMU, Docker,
systemd-nspawn with a real root filesystem image) that this environment does
not have (checked: no qemu-system-x86_64, no docker, no podman, no busybox to
build a minimal chroot target). What *is* available and genuinely usable
without root is an unprivileged overlayfs mount inside a user namespace
(`unshare --user --map-root-user --mount`), which gives copy-on-write
isolation over an arbitrary base directory — real ephemerality for the
filesystem-write half of "run a sample, see what it touched, roll it back".

Each `run_in_guest` call makes its own `unshare --mount` + overlay mount and
tears both down when the command exits — the mount itself never outlives one
call. What persists across calls is the `upper` directory, a plain directory
on the host disk that every call re-mounts fresh; that is where the guest's
cumulative writes actually live, and it is exactly what `snapshot`/
`rollback` operate on.
"""
from __future__ import annotations

import shlex
import shutil
import subprocess
import tarfile
from pathlib import Path
from typing import Any


def _guest_dirs(guest_dir: Path) -> dict[str, Path]:
    return {
        "upper": guest_dir / "upper",
        "work": guest_dir / "work",
        "merged": guest_dir / "merged",
    }


def create_guest(base_dir: str | Path, guest_dir: str | Path) -> dict[str, Any]:
    """Prepare an ephemeral guest rooted at `base_dir` (read-only lower layer).
    `base_dir` is never written to — every write a command makes while
    running in the guest lands in `guest_dir/upper` instead."""
    base = Path(base_dir)
    if not base.is_dir():
        return {"ok": False, "error": f"base_dir is not a directory: {base}"}
    guest = Path(guest_dir)
    dirs = _guest_dirs(guest)
    for d in dirs.values():
        d.mkdir(parents=True, exist_ok=True)
    return {"ok": True, "base_dir": str(base), "guest_dir": str(guest)}


def run_in_guest(base_dir: str | Path, guest_dir: str | Path, argv: list[str], *,
                 timeout: float = 30.0) -> dict[str, Any]:
    """Run `argv` with its cwd set to the guest's merged (base + accumulated
    writes) view. Mounts fresh, runs, unmounts — all within one `unshare`
    call, so no overlay mount outlives this function even if it fails."""
    base = Path(base_dir)
    dirs = _guest_dirs(Path(guest_dir))
    if not all(d.is_dir() for d in dirs.values()):
        return {"ok": False, "error": "guest not created — call create_guest first"}

    cmd = " ".join(shlex.quote(a) for a in argv)
    script = (
        f"mount -t overlay overlay -o lowerdir={shlex.quote(str(base))},"
        f"upperdir={shlex.quote(str(dirs['upper']))},workdir={shlex.quote(str(dirs['work']))} "
        f"{shlex.quote(str(dirs['merged']))} && cd {shlex.quote(str(dirs['merged']))} && {cmd}"
    )
    try:
        proc = subprocess.run(
            ["unshare", "--user", "--map-root-user", "--mount", "sh", "-c", script],
            capture_output=True, text=True, errors="replace", timeout=timeout,
        )
    except FileNotFoundError:
        return {"ok": False, "error": "unshare(1) not found — this guest mechanism needs "
                                      "unprivileged user namespaces (Linux only)"}
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": f"command did not exit within {timeout}s"}

    return {"ok": proc.returncode == 0, "exit_code": proc.returncode,
            "stdout": proc.stdout, "stderr": proc.stderr, "argv": argv}


def snapshot_guest(guest_dir: str | Path, snapshot_path: str | Path) -> dict[str, Any]:
    """Tar up the guest's accumulated writes (the `upper` layer) — restoring
    this later reproduces exactly what the guest had written at this point,
    without ever needing the mount itself to be live."""
    upper = _guest_dirs(Path(guest_dir))["upper"]
    if not upper.is_dir():
        return {"ok": False, "error": "guest not created — call create_guest first"}
    dest = Path(snapshot_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(dest, "w:gz") as tar:
        tar.add(upper, arcname=".")
    return {"ok": True, "snapshot_path": str(dest), "size": dest.stat().st_size}


def rollback_guest(guest_dir: str | Path, snapshot_path: str | Path | None = None) -> dict[str, Any]:
    """Reset the guest's writable layer — to empty (back to the pristine
    base) if no snapshot is given, or to exactly what a prior snapshot held."""
    upper = _guest_dirs(Path(guest_dir))["upper"]
    if not upper.is_dir():
        return {"ok": False, "error": "guest not created — call create_guest first"}
    shutil.rmtree(upper)
    upper.mkdir(parents=True, exist_ok=True)
    if snapshot_path:
        src = Path(snapshot_path)
        if not src.is_file():
            return {"ok": False, "error": f"snapshot not found: {src}"}
        with tarfile.open(src, "r:gz") as tar:
            tar.extractall(upper, filter="data")
        return {"ok": True, "restored_from": str(src)}
    return {"ok": True, "restored_from": None}


def destroy_guest(guest_dir: str | Path) -> dict[str, Any]:
    """Remove the guest entirely. `base_dir` was never touched, so this is
    the only cleanup a caller owes.

    Overlayfs's `work/work` subdirectory is created by (and owned by) the
    mapped root identity inside the user namespace, not the real calling
    user, so a plain `rmtree` gets `EPERM` on it — the removal has to run
    under that same `unshare --map-root-user` identity.
    """
    guest = Path(guest_dir)
    if not guest.is_dir():
        return {"ok": True, "guest_dir": str(guest)}
    proc = subprocess.run(
        ["unshare", "--user", "--map-root-user", "rm", "-rf", str(guest)],
        capture_output=True, text=True, errors="replace",
    )
    if proc.returncode != 0 and guest.is_dir():
        return {"ok": False, "error": f"rm -rf under unshare failed: {proc.stderr.strip()}"}
    return {"ok": True, "guest_dir": str(guest)}
