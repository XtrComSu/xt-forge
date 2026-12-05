"""Deep multi-source research engine with evidence connection graph & Research Tree."""
from __future__ import annotations

import hashlib
import re
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from ..version import xt_home
from .mem.flash import Flash
from .mem.scopes import project_scope
from .mem.search import search as mem_search
from .mem.store import Store
from .route import guard, pack

_HEX_RE = re.compile(r"\b0x[0-9a-fA-F]{3,16}\b")
_IDENT_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]{3,}\b")
_STOP_WORDS = {
    "this", "that", "with", "from", "into", "when", "where", "what", "which",
    "true", "false", "none", "null", "verified", "inferred", "falsified", "code",
}


def _extract_entities(text: str) -> set[str]:
    ents: set[str] = set()
    for m in _HEX_RE.findall(text):
        ents.add(m.lower())
    for m in _IDENT_RE.findall(text):
        low = m.lower()
        if low not in _STOP_WORDS:
            ents.add(low)
    return ents


def _connect_evidence(nodes: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Build typed edges (`corroborates`, `contradicts`, `anchors`, `tracks`) across layers."""
    edges: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()

    for i, a in enumerate(nodes):
        ents_a = a["_entities"]
        if not ents_a:
            continue
        for b in nodes[i + 1:]:
            if a["layer"] == b["layer"]:
                continue
            shared = sorted(ents_a & b["_entities"])
            # Require either a shared hex VA or >= 2 shared identifiers, or 1 exact symbol if short
            hex_shared = [s for s in shared if s.startswith("0x")]
            if not hex_shared and len(shared) < 2:
                continue

            if a.get("status") == "falsified" or b.get("status") == "falsified":
                rel = "contradicts"
            elif "FLASH" in (a["layer"], b["layer"]):
                rel = "tracks"
            elif "BINARY" in (a["layer"], b["layer"]) or "RE_INDEX" in (a["layer"], b["layer"]):
                rel = "anchors"
            else:
                rel = "corroborates"

            key = (a["id"], b["id"], rel)
            if key in seen:
                continue
            seen.add(key)
            edges.append({
                "from": a["id"],
                "to": b["id"],
                "rel": rel,
                "shared": (hex_shared + [s for s in shared if not s.startswith("0x")])[:6],
            })
    return edges


def _build_research_tree(
    topic: str,
    root: str,
    nodes: list[dict[str, Any]],
    edges: list[dict[str, Any]],
    binary_path: str | None,
) -> dict[str, Any]:
    """Organize connected evidence into a hierarchical Research Tree + gaps."""
    buckets: dict[str, list[dict[str, Any]]] = {
        "Verified & Corroborated": [],
        "Code & Symbol Paths": [],
        "RE Index & Binary Anchors": [],
        "Hot Flash & Durable Memory": [],
        "Falsified Dead Ends": [],
    }
    corroborated_ids = {e["from"] for e in edges if e["rel"] == "corroborates"} | {
        e["to"] for e in edges if e["rel"] == "corroborates"
    }

    for n in nodes:
        if n.get("status") == "falsified":
            buckets["Falsified Dead Ends"].append(n)
        elif n.get("status") == "verified" or n["id"] in corroborated_ids:
            buckets["Verified & Corroborated"].append(n)
        elif n["layer"] == "CODE":
            buckets["Code & Symbol Paths"].append(n)
        elif n["layer"] in ("RE_INDEX", "BINARY", "RE_NOTEPAD"):
            buckets["RE Index & Binary Anchors"].append(n)
        else:
            buckets["Hot Flash & Durable Memory"].append(n)

    gaps: list[str] = []
    if not buckets["Verified & Corroborated"]:
        gaps.append("No cross-layer corroborated or verified evidence yet; run `re review` or `code callers`.")
    if not buckets["Code & Symbol Paths"]:
        gaps.append("No AST code evidence matched topic; widen `--path` or check symbol spelling.")
    if binary_path and not any(n["layer"] == "BINARY" for n in nodes):
        gaps.append(f"No direct string/xref anchor found in `{binary_path}` for `{topic}`.")
    if not gaps:
        gaps.append("All primary layers populated; verify remaining inferred claims with `re review`.")

    branches = [
        {"branch": name, "count": len(items), "nodes": [{k: v for k, v in it.items() if k != "_entities"} for it in items]}
        for name, items in buckets.items()
        if items
    ]
    return {"topic": topic, "root": root, "branches": branches, "edges": edges, "gaps": gaps}


def _render_tree_markdown(tree: dict[str, Any]) -> str:
    lines = [
        f"# Research Tree: {tree['topic']}",
        f"- **Root:** `{tree['root']}`",
        f"- **Branches:** {len(tree['branches'])} | **Evidence Connections:** {len(tree['edges'])}",
        "",
        "```text",
        f"{tree['topic']}",
    ]
    branches = tree["branches"]
    for b_idx, br in enumerate(branches):
        is_last_b = b_idx == len(branches) - 1 and not tree["gaps"]
        b_conn = "└── " if is_last_b else "├── "
        b_pad = "    " if is_last_b else "│   "
        lines.append(f"{b_conn}{br['branch']} ({br['count']})")
        for n_idx, nd in enumerate(br["nodes"]):
            is_last_n = n_idx == len(br["nodes"]) - 1
            n_conn = "└── " if is_last_n else "├── "
            lines.append(f"{b_pad}{n_conn}[{nd['id']}] ({nd['layer']}) {nd['label']}")

    if tree["gaps"]:
        lines.append("└── Open Gaps & Next Probes")
        for g_idx, g in enumerate(tree["gaps"]):
            g_conn = "└── " if g_idx == len(tree["gaps"]) - 1 else "├── "
            lines.append(f"    {g_conn}{g}")
    lines.append("```")

    if tree["edges"]:
        lines.extend(["", "## Evidence Connections"])
        for e in tree["edges"]:
            shared = ", ".join(e["shared"])
            lines.append(f"- `[{e['from']}]` --**{e['rel']}**--> `[{e['to']}]` (shared: `{shared}`)")

    return "\n".join(lines)


def run_research(
    topic: str,
    *,
    root: str | Path = ".",
    binary_path: str | Path | None = None,
    k: int = 5,
    save_dossier: bool = False,
    mem_db_path: str | Path | None = None,
    notepad_db_path: str | Path | None = None,
    index_db_path: str | Path | None = None,
    flash_base: str | Path | None = None,
) -> dict[str, Any]:
    """Fan out across memory, flash, RE notepad, FTS5 index, code AST, and binary anchors."""
    t0 = time.monotonic()
    topic = topic.strip()
    if not topic:
        return {"ok": False, "err": "research requires a non-empty topic"}
    canon = guard.read_guard(root)
    tokens = [t.lower() for t in re.split(r"\s+", topic) if t.strip()]

    def _query_mem() -> list[dict[str, Any]]:
        db = Path(mem_db_path) if mem_db_path else (xt_home() / "mem.db")
        if not db.is_file():
            return []
        st = Store(db)
        try:
            scopes = [project_scope(str(canon)), "global"]
            res = mem_search(st, query=topic, scopes=scopes, k=k, token_budget=900)
            return [r["record"] for r in res.get("results") or []]
        finally:
            st.close()

    def _query_flash() -> list[dict[str, Any]]:
        fl = Flash(flash_base)
        hits: list[dict[str, Any]] = []
        for sc in ("global", "re:global"):
            for r in fl.find(topic, sc, top=k):
                hits.append(r)
        return hits[:k]

    def _query_notepad() -> list[dict[str, Any]]:
        from .re.notepad import list_notes
        listed = list_notes(binary_path=binary_path, limit=50, flash_base=flash_base, db_path=notepad_db_path)
        out: list[dict[str, Any]] = []
        for n in listed.get("notes", []):
            hay = f"{n.get('claim', '')} {n.get('va', '')} {n.get('evidence', '')}".lower()
            if any(tok in hay for tok in tokens):
                out.append(n)
                if len(out) >= k:
                    break
        return out

    def _query_re_index() -> list[dict[str, Any]]:
        from .re.index import grep_index
        try:
            res = grep_index(topic, limit=k, db_path=index_db_path)
            return list(res.get("hits") or [])
        except Exception:
            return []

    def _query_code() -> list[dict[str, Any]]:
        res = pack.pack(str(canon), topic, token_budget=900, file_limit=6, use_symbols=True)
        if not res.get("ok"):
            return []
        return list((res.get("data") or {}).get("evidence") or [])

    def _query_binary() -> list[dict[str, Any]]:
        if not binary_path or not Path(binary_path).is_file():
            return []
        from .re.native_engine import dispatch_native
        hits: list[dict[str, Any]] = []
        hex_m = _HEX_RE.search(topic)
        if hex_m:
            xr = dispatch_native("xrefs", binary_path, hex_m.group(0))
            for x in xr.get("xrefs", [])[:k]:
                hits.append({"kind": x.get("kind", "xref"), "va": x.get("site_va"), "text": f"xref to {hex_m.group(0)}"})
        sr = dispatch_native("findstr", binary_path, tokens[0] if tokens else topic)
        for s in sr.get("strings", [])[:k]:
            hits.append({"kind": "string", "va": s.get("offset"), "text": s.get("text", "")})
        return hits[:k]

    with ThreadPoolExecutor(max_workers=6) as pool:
        f_mem = pool.submit(_query_mem)
        f_flash = pool.submit(_query_flash)
        f_note = pool.submit(_query_notepad)
        f_idx = pool.submit(_query_re_index)
        f_code = pool.submit(_query_code)
        f_bin = pool.submit(_query_binary)

        mem_hits = f_mem.result()
        flash_hits = f_flash.result()
        note_hits = f_note.result()
        idx_hits = f_idx.result()
        code_hits = f_code.result()
        bin_hits = f_bin.result()

    nodes: list[dict[str, Any]] = []

    def _add_node(layer: str, label: str, raw_text: str, *, status: str = "recorded") -> None:
        nid = f"N{len(nodes) + 1}"
        nodes.append({
            "id": nid,
            "layer": layer,
            "status": status,
            "label": label[:120],
            "_entities": _extract_entities(f"{label} {raw_text}"),
        })

    for m in mem_hits[:k]:
        _add_node("MEM", f"{m.get('title', '')}", str(m.get("body", "")))
    for fl in flash_hits[:k]:
        _add_node("FLASH", f"{fl.get('k', '')}: {str(fl.get('v', ''))[:80]}", str(fl.get("v", "")))
    for n in note_hits[:k]:
        va_part = f" @ {n['va']}" if n.get("va") else ""
        _add_node("RE_NOTEPAD", f"[{n.get('status')}] {n.get('claim', '')}{va_part}", str(n.get("evidence", "")), status=str(n.get("status", "inferred")))
    for ix in idx_hits[:k]:
        _add_node("RE_INDEX", f"{ix.get('name') or ix.get('va')}: {ix.get('snippet', '')}", f"{ix.get('va', '')} {ix.get('snippet', '')}")
    for c in code_hits[:k]:
        _add_node("CODE", f"{c.get('path')}:L{c.get('line')} {c.get('symbol', '')}", f"{c.get('path', '')} {c.get('snippet', '')} {c.get('symbol', '')}")
    for b in bin_hits[:k]:
        _add_node("BINARY", f"{b.get('kind')} @ {b.get('va')}: {b.get('text', '')[:60]}", f"{b.get('va', '')} {b.get('text', '')}")

    edges = _connect_evidence(nodes)
    tree = _build_research_tree(topic, str(canon), nodes, edges, str(binary_path) if binary_path else None)
    dossier_text = _render_tree_markdown(tree)

    saved_path = None
    if save_dossier:
        ddir = xt_home() / "research"
        ddir.mkdir(parents=True, exist_ok=True)
        slug = hashlib.sha256(topic.encode("utf-8")).hexdigest()[:12]
        out_file = ddir / f"dossier_{slug}.md"
        out_file.write_text(dossier_text + "\n", encoding="utf-8")
        saved_path = str(out_file)

    return {
        "ok": True,
        "topic": topic,
        "root": str(canon),
        "memory_count": len(mem_hits),
        "flash_count": len(flash_hits),
        "notepad_count": len(note_hits),
        "re_index_count": len(idx_hits),
        "code_count": len(code_hits),
        "binary_count": len(bin_hits),
        "connections_count": len(edges),
        "memory_hits": mem_hits[:k],
        "code_evidence": code_hits[:k],
        "tree": tree,
        "dossier": dossier_text,
        "saved_path": saved_path,
        "ms": int((time.monotonic() - t0) * 1000),
        "engine": "python",
    }
