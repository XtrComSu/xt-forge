"""`re wine-run` — run a target under Wine and summarize its relay trace
(issues.md §7 table item 13, part of §8 Phase 3 item 17's scope).

`--summarise` replaces grepping a multi-million-line `WINEDEBUG=+relay` log by
hand (issues.md's own field report: 2.6M lines, manual grep) with a parsed
top-APIs/last-calls/anti-VM-tell-tale summary. Diffing that against a second,
real-Windows run of the same binary (the other half of §4.6's "live target
diffing") needs a real Windows side to compare against, which this
environment does not have — this module only covers the Wine side, honestly.
"""
from __future__ import annotations

import re
import subprocess
from collections import Counter
from pathlib import Path
from typing import Any

_CALL_RE = re.compile(r"^[0-9a-f]+:Call\s+([\w.]+)\.(\w+)\(")
_RET_RE = re.compile(r"^[0-9a-f]+:Ret\s+([\w.]+)\.(\w+)\(\)\s+retval=(\S+)")

# APIs commonly used to detect a debugger, VM, or sandbox — the same shape of
# check `guards.py` locates once you already know the string it logs.
ANTI_VM_TELLTALES = {
    "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess",
    "OutputDebugStringA", "OutputDebugStringW", "NtSetInformationThread",
    "NtQuerySystemInformation", "GetTickCount", "GetTickCount64", "QueryPerformanceCounter",
    "IsProcessorFeaturePresent", "RegOpenKeyExA", "RegOpenKeyExW", "RegQueryValueExA",
    "RegQueryValueExW", "NtQueryObject", "FindWindowA", "FindWindowW",
}


def summarize_relay_log(log_text: str, *, top: int = 15, tail: int = 20) -> dict[str, Any]:
    """Parse `WINEDEBUG=+relay` output text into a compact summary."""
    call_counts: Counter[str] = Counter()
    anti_vm_counts: Counter[str] = Counter()
    lines = log_text.splitlines()
    last_calls: list[str] = []

    for line in lines:
        m = _CALL_RE.match(line)
        if not m:
            continue
        module, func = m.group(1), m.group(2)
        key = f"{module}.{func}"
        call_counts[key] += 1
        if func in ANTI_VM_TELLTALES:
            anti_vm_counts[key] += 1
        last_calls.append(line.strip())

    return {
        "ok": True,
        "total_calls": sum(call_counts.values()),
        "unique_apis": len(call_counts),
        "top_apis": [{"api": k, "count": v} for k, v in call_counts.most_common(top)],
        "anti_vm_tell_tales": [{"api": k, "count": v} for k, v in anti_vm_counts.most_common()],
        "last_calls": last_calls[-tail:],
    }


def run_under_wine(argv: list[str], *, timeout: float = 30.0, wine_bin: str = "wine",
                   top: int = 15, tail: int = 20) -> dict[str, Any]:
    """Run `argv[0]` under Wine with relay tracing on, then summarize the
    trace. Relay output goes to stderr; a huge trace is kept in memory only
    long enough to summarize, never written out whole."""
    if not argv:
        return {"ok": False, "error": "argv must be non-empty"}
    env = {"WINEDEBUG": "+relay"}
    import os
    full_env = {**os.environ, **env}
    try:
        proc = subprocess.run(
            [wine_bin, *argv], env=full_env, capture_output=True,
            text=True, errors="replace", timeout=timeout,
        )
    except FileNotFoundError:
        return {"ok": False, "error": f"wine binary not found: {wine_bin!r}"}
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": f"target did not exit within {timeout}s under wine"}

    summary = summarize_relay_log(proc.stderr, top=top, tail=tail)
    summary["exit_code"] = proc.returncode
    summary["argv"] = argv
    return summary


def summarize_relay_log_file(path: str | Path, *, top: int = 15, tail: int = 20) -> dict[str, Any]:
    try:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return {"ok": False, "error": str(exc)}
    return summarize_relay_log(text, top=top, tail=tail)
