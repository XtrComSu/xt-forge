"""Cross-build constant & anchor drift detector (`re drift`)."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from .consts import verify_header_consts


def check_drift(
    old_bin: str | Path,
    new_bin: str | Path,
    header_path: str | Path,
) -> dict[str, Any]:
    """Compare header macro validity between `old_bin` and `new_bin`."""
    old_res = verify_header_consts(header_path, old_bin)
    new_res = verify_header_consts(header_path, new_bin)
    if not old_res.get("ok") and "error" in old_res:
        return old_res
    if not new_res.get("ok") and "error" in new_res:
        return new_res

    new_map = {m["name"]: m for m in new_res.get("macros", [])}
    rows: list[dict[str, Any]] = []
    for m in old_res.get("macros", []):
        name = m["name"]
        nm = new_map.get(name, {})
        old_ok = m["status"] == "PASS"
        new_ok = nm.get("status") == "PASS"
        if old_ok and new_ok and m.get("segment") == nm.get("segment"):
            status = "mapped_same_segment"
        elif old_ok and new_ok:
            status = "moved_segment"
        else:
            status = "broken_or_unmapped"
        rows.append({
            "macro": name,
            "value": m["value"],
            "old_status": m["status"],
            "new_status": nm.get("status", "MISSING"),
            "drift_status": status,
        })
    return {"ok": True, "macros": rows}
