"""`xtforge proc kill` — see `xtforge.core.procguard` for the self-exclusion logic."""
from __future__ import annotations

import json

from .common import _out


def cmd_proc(args):
    from ..core import procguard
    verb = getattr(args, "proc_verb", "kill")
    pattern = (getattr(args, "pattern", None) or "").strip()
    if verb == "kill":
        if not pattern:
            res = {"ok": False, "error": "usage: xtforge proc kill --pattern <text|regex>"}
            return _out(args, res, json.dumps(res, indent=2), code=2)
        res = procguard.kill_matching(
            pattern,
            regex=bool(getattr(args, "regex", False)),
            apply=bool(getattr(args, "yes", False)),
            sig=getattr(args, "signal", "TERM") or "TERM",
        )
        if res.get("ok") and not res.get("applied"):
            lines = [res["note"], f"excluded (self + ancestors): {res['excluded_pids']}"]
            lines += [f"  pid {m['pid']:<8} {m['cmdline'][:100]}" for m in res["matched"]]
            human = "\n".join(lines)
        else:
            human = json.dumps(res, indent=2)
        return _out(args, res, human, code=0 if res.get("ok") else 1)
    res = {"ok": False, "error": f"unknown proc verb: {verb}"}
    return _out(args, res, json.dumps(res, indent=2), code=2)
