"""Evidence-based RE review & flash-memory-backed notepad (`re note`, `re falsify`, `re review`).

Integrates hot `xtforge flash` memory (TTL + pinning) with a durable SQLite
ledger keyed by `BinaryView` SHA-256 so claims carry provenance, falsified
hypotheses are never re-tested, and stale offsets are flagged on binary updates.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import time
from pathlib import Path
from typing import Any

from ...version import xt_home
from ..mem.flash import Flash
from .binview import BinaryView
from .consts import read_segments, verify_header_consts

VALID_STATUSES = ("verified", "recorded", "inferred", "falsified", "unresolved")


def _open_notepad_db(db_path: str | Path | None = None) -> sqlite3.Connection:
    p = Path(db_path) if db_path else (xt_home() / "re_notepad.db")
    p.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(p))
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS re_notes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            bin_sha256 TEXT NOT NULL DEFAULT '',
            bin_name TEXT NOT NULL DEFAULT '',
            claim TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'inferred',
            va TEXT NOT NULL DEFAULT '',
            file_offset TEXT NOT NULL DEFAULT '',
            evidence TEXT NOT NULL DEFAULT '',
            verified_by TEXT NOT NULL DEFAULT '',
            tags TEXT NOT NULL DEFAULT '[]',
            pinned INTEGER NOT NULL DEFAULT 0,
            created_at INTEGER NOT NULL
        )
        """
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_renotes_sha ON re_notes(bin_sha256)")
    # Additive migration (issues.md §4.3/§8 Phase 3 item 15): a `supersedes` link and a
    # content hash per claim turn the flat ledger into an evidence graph — which claim
    # replaced which, and whether a claim's evidence changed without anyone saying so —
    # without touching any existing row or column.
    for ddl in ("ALTER TABLE re_notes ADD COLUMN supersedes INTEGER NOT NULL DEFAULT 0",
               "ALTER TABLE re_notes ADD COLUMN content_hash TEXT NOT NULL DEFAULT ''"):
        try:
            conn.execute(ddl)
        except sqlite3.OperationalError as exc:
            if "duplicate column name" not in str(exc):
                raise
    return conn


def _content_hash(claim: str, evidence: str, verified_by: str, va: str) -> str:
    payload = "\x1f".join((claim.strip(), evidence.strip(), verified_by.strip(), (va or "").strip()))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _binary_identity(binary_path: str | Path | None) -> tuple[str, str]:
    if not binary_path:
        return "", ""
    p = Path(binary_path)
    if not p.is_file():
        return "", p.name
    with BinaryView(p) as bv:
        return bv.sha256_chunked(), p.name


def _flash_scope(bin_sha: str) -> str:
    return f"re:{bin_sha[:12]}" if bin_sha else "re:global"


def add_note(
    claim: str,
    *,
    status: str = "inferred",
    binary_path: str | Path | None = None,
    va: str | None = None,
    file_offset: str | None = None,
    evidence: str = "",
    verified_by: str = "",
    pin: bool = False,
    tags: list[str] | None = None,
    ttl_s: int = 604800,
    supersedes: int | None = None,
    flash_base: str | Path | None = None,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Record an evidence-tagged RE note in both SQLite notepad and `xtforge flash`.

    `supersedes` names an earlier note's id this one replaces — the typed link
    that turns the flat ledger into an evidence graph (`evidence_graph()`).
    """
    if not (claim or "").strip():
        return {"ok": False, "error": "claim_must_not_be_empty"}
    st = status.lower().strip()
    if st not in VALID_STATUSES:
        return {"ok": False, "error": f"invalid_status: {status} (expected one of {VALID_STATUSES})"}

    bin_sha, bin_name = _binary_identity(binary_path)
    now = int(time.time())
    tag_list = list(tags or [])
    if st not in tag_list:
        tag_list.append(st)
    content_hash = _content_hash(claim, evidence, verified_by, va or "")

    conn = _open_notepad_db(db_path)
    try:
        if supersedes:
            exists = conn.execute("SELECT 1 FROM re_notes WHERE id = ?", (int(supersedes),)).fetchone()
            if not exists:
                return {"ok": False, "error": f"supersedes references unknown note id: {supersedes}"}
        cur = conn.execute(
            """
            INSERT INTO re_notes(
                bin_sha256, bin_name, claim, status, va, file_offset,
                evidence, verified_by, tags, pinned, created_at,
                supersedes, content_hash
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                bin_sha,
                bin_name,
                claim.strip(),
                st,
                (va or "").strip(),
                (file_offset or "").strip(),
                evidence.strip(),
                verified_by.strip(),
                json.dumps(tag_list),
                int(bool(pin)),
                now,
                int(supersedes or 0),
                content_hash,
            ),
        )
        conn.commit()
        note_id = int(cur.lastrowid)
    finally:
        conn.close()

    # Mirror into xtforge flash hot memory
    fl = Flash(flash_base)
    scope = _flash_scope(bin_sha)
    flash_val = f"[{st}] {claim.strip()}"
    if va:
        flash_val += f" @ {va}"
    if evidence:
        flash_val += f" | evidence: {evidence.strip()}"
    f_rec = fl.set(
        flash_val,
        key=f"note-{note_id}",
        scope=scope,
        tags=tag_list,
        ttl_s=ttl_s,
        src="re-notepad",
    )
    if pin:
        fl.pin(f_rec["k"], scope=scope)

    return {
        "ok": True,
        "id": note_id,
        "bin_sha256": bin_sha,
        "scope": scope,
        "status": st,
        "claim": claim.strip(),
        "flash_id": f_rec["id"],
        "pinned": bool(pin),
        "content_hash": content_hash,
        "supersedes": int(supersedes) if supersedes else None,
    }


def falsify_claim(
    claim: str,
    *,
    evidence: str,
    binary_path: str | Path | None = None,
    va: str | None = None,
    supersedes: int | None = None,
    flash_base: str | Path | None = None,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Record a disproved hypothesis and pin it in `flash` so it is not re-tested."""
    if not (evidence or "").strip():
        return {"ok": False, "error": "falsify_requires_evidence"}
    return add_note(
        claim,
        status="falsified",
        binary_path=binary_path,
        va=va,
        evidence=evidence,
        verified_by="falsification",
        pin=True,
        tags=["falsified"],
        supersedes=supersedes,
        flash_base=flash_base,
        db_path=db_path,
    )


def list_notes(
    *,
    binary_path: str | Path | None = None,
    status: str | None = None,
    limit: int = 50,
    flash_base: str | Path | None = None,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """List notepad entries, flagging stale hashes, plus live `flash` pinned items."""
    cur_sha, _ = _binary_identity(binary_path)
    conn = _open_notepad_db(db_path)
    try:
        sql = (
            "SELECT id, bin_sha256, bin_name, claim, status, va, file_offset, "
            "evidence, verified_by, pinned, created_at FROM re_notes"
        )
        params: list[Any] = []
        if status:
            sql += " WHERE status = ?"
            params.append(status.lower().strip())
        sql += " ORDER BY id DESC LIMIT ?"
        params.append(limit)
        rows = conn.execute(sql, params).fetchall()
    finally:
        conn.close()

    notes: list[dict[str, Any]] = []
    for r in rows:
        note_sha = r[1]
        stale = bool(cur_sha and note_sha and cur_sha != note_sha)
        notes.append({
            "id": r[0],
            "bin_sha256": note_sha,
            "bin_name": r[2],
            "claim": r[3],
            "status": r[4],
            "va": r[5],
            "file_offset": r[6],
            "evidence": r[7],
            "verified_by": r[8],
            "pinned": bool(r[9]),
            "stale": stale,
        })

    fl = Flash(flash_base)
    flash_items = fl.list(_flash_scope(cur_sha), n=limit)
    return {"ok": True, "count": len(notes), "notes": notes, "flash_items": flash_items}


def evidence_graph(binary_path: str | Path | None = None, *,
                   db_path: str | Path | None = None) -> dict[str, Any]:
    """The notepad ledger as a graph: every note is a node, every `supersedes`
    link is a typed edge (issues.md §4.3/§8 Phase 3 item 15). Also flags
    content-hash collisions across different ids — the same claim+evidence
    recorded twice under separate notes, which usually means a re-run that
    should have been a `supersedes` link instead."""
    cur_sha, _ = _binary_identity(binary_path)
    conn = _open_notepad_db(db_path)
    try:
        sql = ("SELECT id, claim, status, supersedes, content_hash, created_at "
              "FROM re_notes")
        params: list[Any] = []
        if cur_sha:
            sql += " WHERE bin_sha256 = ?"
            params.append(cur_sha)
        rows = conn.execute(sql, params).fetchall()
    finally:
        conn.close()

    nodes = [{"id": r[0], "claim": r[1], "status": r[2], "content_hash": r[4],
             "created_at": r[5]} for r in rows]
    edges = [{"from": r[0], "to": r[3], "rel": "supersedes"} for r in rows if r[3]]

    by_hash: dict[str, list[int]] = {}
    for r in rows:
        if r[4]:
            by_hash.setdefault(r[4], []).append(r[0])
    duplicate_content = [ids for ids in by_hash.values() if len(ids) > 1]

    return {
        "ok": True, "bin_sha256": cur_sha, "node_count": len(nodes),
        "edge_count": len(edges), "nodes": nodes, "edges": edges,
        "duplicate_content_groups": duplicate_content,
    }


def review_evidence(
    binary_path: str | Path,
    *,
    header_path: str | Path | None = None,
    flash_base: str | Path | None = None,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Audit RE claims & headers against binary segments, hashes, and provenance rules."""
    p = Path(binary_path)
    if not p.is_file():
        return {"ok": False, "error": f"binary_not_found: {p}"}

    with BinaryView(p) as bv:
        cur_sha = bv.sha256_chunked()
        seg_res = read_segments(bv)

    segments = seg_res.get("segments", []) if seg_res.get("ok") else []
    listed = list_notes(binary_path=p, limit=500, flash_base=flash_base, db_path=db_path)
    notes = listed["notes"]

    counts = {s: 0 for s in VALID_STATUSES}
    issues: list[dict[str, Any]] = []
    stale_count = 0
    unmapped_count = 0

    for n in notes:
        st = n["status"]
        if st in counts:
            counts[st] += 1
        if n["stale"]:
            stale_count += 1
            issues.append({"id": n["id"], "kind": "stale_binary_hash", "claim": n["claim"]})
        if st == "verified" and (not n["evidence"] or not n["verified_by"]):
            issues.append({"id": n["id"], "kind": "verified_missing_provenance", "claim": n["claim"]})
        if n["va"] and segments and st != "falsified":
            try:
                va_int = int(n["va"], 0)
                mapped = any(s["vaddr"] <= va_int < s["vaddr"] + s["memsz"] for s in segments)
                if not mapped:
                    unmapped_count += 1
                    issues.append({"id": n["id"], "kind": "unmapped_va", "va": n["va"], "claim": n["claim"]})
            except ValueError:
                issues.append({"id": n["id"], "kind": "invalid_va_format", "va": n["va"], "claim": n["claim"]})

    consts_res: dict[str, Any] | None = None
    if header_path:
        consts_res = verify_header_consts(header_path, p)
        if not consts_res.get("ok"):
            issues.append({"kind": "header_consts_failed", "failed": consts_res.get("failed", 0)})

    if unmapped_count > 0 or (consts_res is not None and not consts_res.get("ok")):
        verdict = "FAIL"
    elif issues or counts["inferred"] > 0 or counts["unresolved"] > 0:
        verdict = "NEEDS_EVIDENCE"
    else:
        verdict = "PASS"

    return {
        "ok": verdict != "FAIL",
        "verdict": verdict,
        "bin_sha256": cur_sha,
        "summary": {**counts, "stale": stale_count, "unmapped": unmapped_count},
        "issues": issues,
        "consts_check": consts_res,
        "flash_count": len(listed["flash_items"]),
    }


def campaign_report(
    binary_path: str | Path,
    *,
    title: str = "",
    out_path: str | Path | None = None,
    flash_base: str | Path | None = None,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Render the notepad ledger as the operator/maintainer Markdown report
    issues.md §2 item 17 asked for — this is the durable campaign state a long
    session currently keeps as a hand-written `HANDOFF.md`.

    The ledger (`add_note`/`falsify_claim`) is already append-only and keyed by
    binary SHA-256; this only formats what is already there, by status, with
    every claim's evidence and verifier attached.
    """
    p = Path(binary_path)
    listed = list_notes(binary_path=p, limit=2000, flash_base=flash_base, db_path=db_path)
    audit = review_evidence(p, flash_base=flash_base, db_path=db_path)
    notes = listed["notes"]

    by_status: dict[str, list[dict[str, Any]]] = {s: [] for s in VALID_STATUSES}
    for n in notes:
        by_status.setdefault(n["status"], []).append(n)

    lines: list[str] = [
        f"# {title or 'Campaign report'}",
        "",
        f"Binary: `{p.name}` (`{audit.get('bin_sha256', '')[:16]}…`)",
        f"Verdict: **{audit.get('verdict', 'UNKNOWN')}**",
        "",
        "## Summary",
        "",
        f"| status | count |",
        f"|---|---|",
    ]
    for status in VALID_STATUSES:
        lines.append(f"| {status} | {len(by_status.get(status, []))} |")
    lines += ["", f"stale (binary changed since claim): {audit['summary'].get('stale', 0)}",
              f"unmapped VAs: {audit['summary'].get('unmapped', 0)}", ""]

    for status in VALID_STATUSES:
        entries = by_status.get(status, [])
        if not entries:
            continue
        lines.append(f"## {status}")
        lines.append("")
        for n in entries:
            loc = f" @ {n['va']}" if n["va"] else ""
            lines.append(f"- **{n['claim']}**{loc}")
            if n["evidence"]:
                lines.append(f"  - evidence: {n['evidence']}")
            if n["verified_by"]:
                lines.append(f"  - verified by: {n['verified_by']}")
            if n["stale"]:
                lines.append("  - ⚠ stale: recorded against a different binary hash")
        lines.append("")

    if audit.get("issues"):
        lines.append("## Open issues")
        lines.append("")
        for issue in audit["issues"]:
            lines.append(f"- [{issue.get('kind')}] {issue.get('claim', issue)}")
        lines.append("")

    markdown = "\n".join(lines)
    write_blocked = None
    if out_path:
        from ..scan import guard_write
        gate = guard_write(out_path, markdown)
        if gate["ok"]:
            Path(out_path).write_text(markdown, encoding="utf-8")
        else:
            write_blocked = gate["findings"]

    return {
        "ok": write_blocked is None, "bin_sha256": audit.get("bin_sha256", ""),
        "verdict": audit.get("verdict"), "note_count": len(notes), "markdown": markdown,
        "out_path": str(out_path) if out_path and write_blocked is None else None,
        **({"write_blocked": write_blocked} if write_blocked else {}),
    }
