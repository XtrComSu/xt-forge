"""SQLite FTS5 pseudo-C / summary index (`re index`, `re grep`, `re carry`)."""
from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any

from ...version import xt_home


def _open_index_db(db_path: str | Path | None = None) -> sqlite3.Connection:
    p = Path(db_path) if db_path else (xt_home() / "re_index.db")
    p.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(p))
    conn.execute(
        "CREATE VIRTUAL TABLE IF NOT EXISTS fn_fts USING fts5(sha256, va, name, fingerprint, body)"
    )
    return conn


def index_functions(
    sha256: str,
    entries: list[dict[str, str]],
    *,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Insert or replace indexed function summaries/pseudo-C into FTS5."""
    conn = _open_index_db(db_path)
    try:
        conn.execute("DELETE FROM fn_fts WHERE sha256 = ?", (sha256,))
        rows = [
            (sha256, e.get("va", ""), e.get("name", ""), e.get("fingerprint", ""), e.get("body", ""))
            for e in entries
        ]
        conn.executemany("INSERT INTO fn_fts(sha256, va, name, fingerprint, body) VALUES (?, ?, ?, ?, ?)", rows)
        conn.commit()
        return {"ok": True, "sha256": sha256, "indexed": len(rows)}
    finally:
        conn.close()


def grep_index(
    query: str,
    *,
    sha256: str | None = None,
    limit: int = 50,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Full-text grep over indexed pseudo-C/function summaries."""
    conn = _open_index_db(db_path)
    try:
        if sha256:
            cur = conn.execute(
                "SELECT sha256, va, name, fingerprint, snippet(fn_fts, 4, '[', ']', '...', 12) "
                "FROM fn_fts WHERE fn_fts MATCH ? AND sha256 = ? LIMIT ?",
                (query, sha256, limit),
            )
        else:
            cur = conn.execute(
                "SELECT sha256, va, name, fingerprint, snippet(fn_fts, 4, '[', ']', '...', 12) "
                "FROM fn_fts WHERE fn_fts MATCH ? LIMIT ?",
                (query, limit),
            )
        hits = [
            {"sha256": r[0], "va": r[1], "name": r[2], "fingerprint": r[3], "snippet": r[4]}
            for r in cur.fetchall()
        ]
        return {"ok": True, "query": query, "count": len(hits), "hits": hits}
    finally:
        conn.close()


def carry_names(
    old_sha: str,
    new_sha: str,
    *,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Carry named functions from `old_sha` to `new_sha` by matching non-empty fingerprints."""
    conn = _open_index_db(db_path)
    try:
        old_rows = conn.execute(
            "SELECT fingerprint, name, va FROM fn_fts WHERE sha256 = ? AND name != '' AND fingerprint != ''",
            (old_sha,),
        ).fetchall()
        fp_map = {r[0]: (r[1], r[2]) for r in old_rows}
        new_rows = conn.execute(
            "SELECT va, fingerprint FROM fn_fts WHERE sha256 = ? AND fingerprint != ''",
            (new_sha,),
        ).fetchall()
        carried: list[dict[str, str]] = []
        for new_va, fp in new_rows:
            if fp in fp_map:
                name, old_va = fp_map[fp]
                carried.append({"name": name, "old_va": old_va, "new_va": new_va, "fingerprint": fp})
        return {"ok": True, "carried_count": len(carried), "carried": carried}
    finally:
        conn.close()
