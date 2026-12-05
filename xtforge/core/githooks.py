"""Pre-commit staged-file-size guard (issues.md §3/§8 Phase 4 item 21).

"reject any staged file over a configurable size threshold (default comfortably
under GitHub's 100 MB hard limit) and warn on binary-artifact extensions by
default allow-list." This module is the check itself, callable standalone for
testing; `install_pre_commit_hook` wires it into `.git/hooks/pre-commit` for
whoever opts in — it is not installed automatically.
"""
from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any

DEFAULT_MAX_BYTES = 50 * 1024 * 1024  # half of GitHub's 100 MB hard limit
WARN_EXTENSIONS = {
    ".zip", ".tar", ".gz", ".7z", ".iso", ".exe", ".dll", ".so", ".dylib",
    ".bin", ".img", ".dmg", ".pkg", ".whl", ".pdb",
}


def _staged_files(repo_root: str | Path) -> list[str]:
    out = subprocess.run(
        ["git", "diff", "--cached", "--name-only", "--diff-filter=ACM"],
        cwd=str(repo_root), capture_output=True, text=True, timeout=30,
    )
    if out.returncode != 0:
        return []
    return [line for line in out.stdout.splitlines() if line.strip()]


def check_staged_sizes(repo_root: str | Path = ".",
                       max_bytes: int = DEFAULT_MAX_BYTES) -> dict[str, Any]:
    """Look at every currently-staged file; flag anything over `max_bytes`
    (blocking) or matching a binary-artifact extension (warning only)."""
    root = Path(repo_root)
    files = _staged_files(root)
    oversized: list[dict[str, Any]] = []
    warnings: list[dict[str, Any]] = []
    for rel in files:
        full = root / rel
        if not full.is_file():
            continue
        size = full.stat().st_size
        if size > max_bytes:
            oversized.append({"path": rel, "size": size, "max_bytes": max_bytes})
        elif full.suffix.lower() in WARN_EXTENSIONS:
            warnings.append({"path": rel, "size": size, "extension": full.suffix.lower()})
    return {
        "ok": not oversized, "files_checked": len(files),
        "oversized": oversized, "warnings": warnings,
    }


_HOOK_SCRIPT = """#!/bin/sh
# Installed by `xtforge githooks install` (issues.md Phase 4 item 21).
exec python3 -m xtforge.cli githooks check
"""


def install_pre_commit_hook(repo_root: str | Path = ".") -> dict[str, Any]:
    """Write `.git/hooks/pre-commit`. Refuses to overwrite a hook it didn't
    write itself — anything already there might be someone's real hook."""
    root = Path(repo_root)
    hook_path = root / ".git" / "hooks" / "pre-commit"
    if not hook_path.parent.is_dir():
        return {"ok": False, "error": f"not a git repository (no {hook_path.parent})"}
    if hook_path.exists():
        existing = hook_path.read_text(encoding="utf-8", errors="replace")
        if "xtforge githooks check" not in existing:
            return {"ok": False, "error": f"{hook_path} already exists and wasn't "
                                          f"installed by xtforge; not overwriting it"}
    hook_path.write_text(_HOOK_SCRIPT, encoding="utf-8")
    hook_path.chmod(0o755)
    return {"ok": True, "installed": str(hook_path)}
