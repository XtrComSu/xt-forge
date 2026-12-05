"""`xtforge githooks` — see `xtforge.core.githooks` for the size-guard logic."""
from __future__ import annotations

import json

from .common import _out


def cmd_githooks(args):
    from ..core import githooks
    verb = getattr(args, "githooks_verb", "check")
    root = getattr(args, "path", ".") or "."

    if verb == "install":
        res = githooks.install_pre_commit_hook(root)
        human = res.get("installed", res.get("error", ""))
        return _out(args, res, human, code=0 if res.get("ok") else 1)

    max_bytes = getattr(args, "max_bytes", None) or githooks.DEFAULT_MAX_BYTES
    res = githooks.check_staged_sizes(root, max_bytes=max_bytes)
    if res["oversized"]:
        lines = [f"BLOCKED: {len(res['oversized'])} staged file(s) exceed {max_bytes} bytes:"]
        lines += [f"  {f['path']}  ({f['size']} bytes)" for f in res["oversized"]]
    else:
        lines = [f"ok: {res['files_checked']} staged file(s) checked"]
    if res["warnings"]:
        lines.append(f"warning: {len(res['warnings'])} binary-artifact-extension file(s) staged:")
        lines += [f"  {f['path']}  ({f['extension']})" for f in res["warnings"]]
    human = "\n".join(lines)

    return _out(args, res, human, code=0 if res["ok"] else 1)
