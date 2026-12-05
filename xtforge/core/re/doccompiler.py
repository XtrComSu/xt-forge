"""`re docs-compile` — documentation compiler (issues.md §4.7, §8 Phase 3 item
18, first half): claims + evidence -> one document per audience (operator,
maintainer, auditor) without manual merging.

Built against the real shape of `notepad.campaign_report()`'s existing ledger
output (`list_notes`/`review_evidence`/`evidence_graph`) rather than a guessed
one, per the roadmap's own deferral condition: "revisit once `re campaign`
has a few real reports to generalize from." It reuses those three functions
directly instead of re-querying the ledger, the same pattern
`campaign_report` itself already follows.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

from .notepad import VALID_STATUSES, evidence_graph, list_notes, review_evidence


def _operator_doc(title: str, bin_name: str, audit: dict[str, Any],
                  by_status: dict[str, list[dict[str, Any]]]) -> str:
    """What's confirmed and what's broken — no commands, no raw evidence text,
    nothing an operator has to go verify themselves."""
    lines = [f"# {title or 'Status'} — operator summary", "", f"Target: `{bin_name}`",
             f"Verdict: **{audit.get('verdict', 'UNKNOWN')}**", ""]
    verified = by_status.get("verified", [])
    if verified:
        lines.append("## Confirmed working")
        lines.append("")
        for n in verified:
            lines.append(f"- {n['claim']}")
        lines.append("")
    broken = by_status.get("falsified", []) + by_status.get("unresolved", [])
    if broken:
        lines.append("## Not confirmed / known broken")
        lines.append("")
        for n in broken:
            tag = "broken" if n["status"] == "falsified" else "unresolved"
            lines.append(f"- [{tag}] {n['claim']}")
        lines.append("")
    if audit.get("issues"):
        lines.append("## Needs attention")
        lines.append("")
        for issue in audit["issues"]:
            lines.append(f"- {issue.get('kind')}: {issue.get('claim', issue)}")
        lines.append("")
    return "\n".join(lines)


def _maintainer_doc(title: str, bin_name: str, bin_sha256: str, audit: dict[str, Any],
                    by_status: dict[str, list[dict[str, Any]]]) -> str:
    """Every claim with its full evidence and verifier — what `campaign_report`
    already produces, kept identical in shape so existing tooling that reads
    one still reads the other."""
    lines = [f"# {title or 'Status'} — maintainer report", "",
             f"Binary: `{bin_name}` (`{bin_sha256[:16]}…`)",
             f"Verdict: **{audit.get('verdict', 'UNKNOWN')}**", "",
             "## Summary", "", "| status | count |", "|---|---|"]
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
        lines.append("")
    return "\n".join(lines)


def _auditor_doc(title: str, bin_name: str, bin_sha256: str, audit: dict[str, Any],
                 notes: list[dict[str, Any]], graph: dict[str, Any]) -> str:
    """The full provenance trail: every note's id/timestamp/hash, stale flags,
    duplicate-content groups, and supersedes edges — nothing summarized away."""
    lines = [f"# {title or 'Status'} — audit trail", "",
             f"Binary: `{bin_name}`", f"sha256: `{bin_sha256}`",
             f"Verdict: **{audit.get('verdict', 'UNKNOWN')}**", "",
             "## All claims (raw ledger)", ""]
    for n in notes:
        stale = " ⚠ stale" if n["stale"] else ""
        lines.append(f"- id={n['id']} status={n['status']}{stale}: {n['claim']}")
        if n["evidence"]:
            lines.append(f"  - evidence: {n['evidence']}")
        if n["verified_by"]:
            lines.append(f"  - verified by: {n['verified_by']}")
    lines.append("")
    if graph.get("edges"):
        lines.append("## Supersedes edges")
        lines.append("")
        for e in graph["edges"]:
            lines.append(f"- {e['from']} supersedes {e['to']}")
        lines.append("")
    if graph.get("duplicate_content_groups"):
        lines.append("## Duplicate-content groups (same claim+evidence, different ids)")
        lines.append("")
        for group in graph["duplicate_content_groups"]:
            lines.append(f"- ids {group} — likely a re-run that should have used --supersedes")
        lines.append("")
    return "\n".join(lines)


def compile_docs(binary_path: str | Path, *, out_dir: str | Path, title: str = "",
                 flash_base: str | Path | None = None,
                 db_path: str | Path | None = None) -> dict[str, Any]:
    """Render operator/maintainer/auditor documents from one ledger, so a
    campaign's claims+evidence never need manually merging into three docs."""
    p = Path(binary_path)
    audit = review_evidence(p, flash_base=flash_base, db_path=db_path)
    listed = list_notes(binary_path=p, limit=2000, flash_base=flash_base, db_path=db_path)
    graph = evidence_graph(p, db_path=db_path)
    notes = listed["notes"]

    by_status: dict[str, list[dict[str, Any]]] = {s: [] for s in VALID_STATUSES}
    for n in notes:
        by_status.setdefault(n["status"], []).append(n)

    bin_sha256 = audit.get("bin_sha256", "")
    docs = {
        "operator": _operator_doc(title, p.name, audit, by_status),
        "maintainer": _maintainer_doc(title, p.name, bin_sha256, audit, by_status),
        "auditor": _auditor_doc(title, p.name, bin_sha256, audit, notes, graph),
    }

    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    from ..scan import guard_write
    paths: dict[str, str] = {}
    blocked: dict[str, Any] = {}
    for audience, text in docs.items():
        dest = out / f"{audience}.md"
        gate = guard_write(dest, text)
        if gate["ok"]:
            dest.write_text(text, encoding="utf-8")
            paths[f"{audience}_path"] = str(dest)
        else:
            blocked[audience] = gate["findings"]

    result: dict[str, Any] = {"ok": not blocked, "bin_sha256": bin_sha256,
                              "note_count": len(notes), **paths}
    if blocked:
        result["write_blocked"] = blocked
    return result
