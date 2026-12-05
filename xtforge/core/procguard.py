"""`xtforge proc kill` — pattern-matched process termination that never self-matches.

issues.md §3: "`pkill -f` self-matches. Twice a cleanup command killed its own
shell." `pkill -f <pattern>` matches the full command line, which includes the
`pkill -f <pattern>` invocation itself whenever the pattern is broad enough to
appear in its own argv. This walks `/proc` directly, always excludes the
caller's own PID and every ancestor PID, and defaults to a dry run.
"""
from __future__ import annotations

import os
import re
import signal
from pathlib import Path
from typing import Any


def _ancestor_pids(start_pid: int) -> set[int]:
    """The caller's own PID plus every parent up to PID 1 — all exempt from matching."""
    pids = {start_pid}
    pid = start_pid
    for _ in range(64):  # process trees are not infinite; bound the walk
        try:
            stat = Path(f"/proc/{pid}/stat").read_text()
        except OSError:
            break
        # comm may contain spaces/parens; after ')' comes state then ppid.
        close = stat.rfind(")")
        if close == -1:
            break
        fields = stat[close + 2:].split()
        if len(fields) < 2:
            break
        ppid = int(fields[1])
        if ppid <= 1 or ppid in pids:
            pids.add(ppid)
            break
        pids.add(ppid)
        pid = ppid
    return pids


def _cmdline(pid: int) -> str:
    try:
        raw = Path(f"/proc/{pid}/cmdline").read_bytes()
    except OSError:
        return ""
    return raw.replace(b"\x00", b" ").decode("utf-8", errors="replace").strip()


def find_matches(pattern: str, *, regex: bool = False,
                 exempt: set[int] | None = None) -> list[dict[str, Any]]:
    """Every live PID (except the caller and its ancestors) whose cmdline matches."""
    exempt = exempt if exempt is not None else _ancestor_pids(os.getpid())
    matcher = re.compile(pattern) if regex else None
    hits: list[dict[str, Any]] = []
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        if pid in exempt:
            continue
        cmd = _cmdline(pid)
        if not cmd:
            continue
        matched = matcher.search(cmd) if matcher else (pattern in cmd)
        if matched:
            hits.append({"pid": pid, "cmdline": cmd})
    return hits


def kill_matching(pattern: str, *, regex: bool = False, apply: bool = False,
                  sig: str = "TERM") -> dict[str, Any]:
    """Dry-run by default (`apply=False`): report what would be signalled, sign nothing."""
    exempt = _ancestor_pids(os.getpid())
    matches = find_matches(pattern, regex=regex, exempt=exempt)
    sig_num = getattr(signal, f"SIG{sig.upper()}", None)
    if sig_num is None:
        return {"ok": False, "error": f"unknown signal: {sig}"}

    result: dict[str, Any] = {
        "ok": True, "pattern": pattern, "regex": regex, "signal": sig.upper(),
        "excluded_pids": sorted(exempt), "matched": matches, "applied": apply,
    }
    if not apply:
        result["note"] = f"dry run: {len(matches)} process(es) matched; pass apply=True to signal them"
        return result

    killed: list[int] = []
    errors: list[dict[str, Any]] = []
    for m in matches:
        try:
            os.kill(m["pid"], sig_num)
            killed.append(m["pid"])
        except OSError as exc:
            errors.append({"pid": m["pid"], "error": str(exc)})
    result["killed"] = killed
    result["errors"] = errors
    return result
