#!/usr/bin/env python3
"""Render the instrumentation and evidence-ledger diagrams for the README.

The RE verb count in the footer strip is read from the live CLI, not typed in.
"""

from html import escape
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "docs" / "assets"

BG, CARD, EDGE = "#101116", "#1b1d25", "#3b3e4b"
RED, PINK, MUTED, TEXT = "#ff5057", "#ff8589", "#8293ad", "#e8eaf0"
GREEN = "#3ddc97"


def _defs() -> str:
    return (
        '<defs><marker id="a" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" '
        f'markerHeight="7" orient="auto"><path d="M0 0L10 5L0 10z" fill="{MUTED}"/></marker></defs>'
    )


def _flow(title: str, rows: list[list[tuple[str, str, str]]], footer: str) -> str:
    cw, ch, gap, pad = 190, 86, 34, 28
    cols = max(len(r) for r in rows)
    width = pad * 2 + cols * cw + (cols - 1) * gap
    height = 74 + len(rows) * (ch + 46) + 36
    body = [
        f'<rect width="100%" height="100%" rx="16" fill="{BG}"/>',
        f'<path d="M{pad} 20H{pad + 74}L{pad + 67} 26H{pad}Z" fill="{RED}"/>',
        f'<text x="{pad}" y="52" fill="{TEXT}" font-size="18" font-weight="700" '
        f'font-family="system-ui,sans-serif">{escape(title)}</text>',
        _defs(),
    ]
    for r, row in enumerate(rows):
        y = 74 + r * (ch + 46)
        for c, (verb, line1, line2) in enumerate(row):
            x = pad + c * (cw + gap)
            body.append(
                f'<rect x="{x}" y="{y}" width="{cw}" height="{ch}" rx="10" fill="{CARD}" stroke="{EDGE}"/>'
                f'<text x="{x + 16}" y="{y + 30}" fill="{PINK}" font-size="15" font-weight="700" '
                f'font-family="ui-monospace,monospace">{escape(verb)}</text>'
                f'<text x="{x + 16}" y="{y + 54}" fill="{TEXT}" font-size="12" '
                f'font-family="system-ui,sans-serif">{escape(line1)}</text>'
                f'<text x="{x + 16}" y="{y + 72}" fill="{MUTED}" font-size="12" '
                f'font-family="system-ui,sans-serif">{escape(line2)}</text>'
            )
            if c < len(row) - 1:
                body.append(
                    f'<path d="M{x + cw + 4} {y + ch // 2}H{x + cw + gap - 4}" stroke="{MUTED}" '
                    'stroke-width="2" fill="none" marker-end="url(#a)"/>'
                )
    body.append(
        f'<text x="{pad}" y="{height - 16}" fill="{MUTED}" font-size="12" '
        f'font-family="system-ui,sans-serif">{escape(footer)}</text>'
    )
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}" role="img" aria-label="{escape(title)}">\n'
        + "\n".join(body) + "\n</svg>\n"
    )


def verb_count() -> int:
    out = subprocess.run([sys.executable, "-m", "xtforge.cli", "re", "--help"],
                         capture_output=True, text=True, cwd=ROOT, check=True).stdout
    for line in out.splitlines():
        s = line.strip()
        if s.startswith("{") and s.endswith("}"):
            return len(s.strip("{}").split(","))
    return 0


def instrumentation() -> str:
    rows = [
        [("spawn", "ptrace, stopped at entry", "no instruction runs yet"),
         ("patch-run", "write at base + RVA", "resume or re-pause on a timer"),
         ("unpack", "ESP-trick OEP finder", "optional per-packer hook")],
        [("dump", "module image from /proc", "base resolved from maps"),
         ("rebuild-pe", "PE32+ header + sections", "parses back through PEFile"),
         ("iat-rebuild", "import table appended", "FirstThunk kept in place")],
    ]
    return _flow("Process instrumentation to rebuilt PE", rows,
                 "Linux only. Verified against spawned processes, not mocks. OEP is a heuristic, not ground truth.")


def ledger() -> str:
    rows = [
        [("note", "claim + evidence", "status: inferred"),
         ("falsify", "try to break the claim", "verified / falsified"),
         ("review", "stale and orphan audit", "hash-checked evidence")],
        [("evidence-graph", "supersedes + duplicates", "content-hash edges"),
         ("campaign", "per-binary report", "secrets gate on write"),
         ("docs-compile", "operator / maintainer / auditor", "one ledger, three views")],
    ]
    return _flow(f"Evidence ledger across {verb_count()} RE verbs", rows,
                 "One SQLite ledger. Every doc view is a query over it, never a second source of truth.")


def _counts() -> list[tuple[str, str]]:
    import unittest
    tests = unittest.TestLoader().discover(str(ROOT / "tests")).countTestCases()
    skills = len(list((ROOT / "skills").glob("*/XTF-*")))
    return [(str(verb_count()), "RE verbs"), (str(skills), "XTF skills"),
            (f"{tests:,}", "tests in the suite"), ("3", "engines: Python, Rust, Go")]


def stats() -> str:
    items, w, h, pad, gap = _counts(), 700, 150, 28, 16
    cw = (w - pad * 2 - gap * (len(items) - 1)) // len(items)
    body = [f'<rect width="100%" height="100%" rx="16" fill="{BG}"/>',
            f'<path d="M{pad} 20H{pad + 74}L{pad + 67} 26H{pad}Z" fill="{RED}"/>']
    for i, (num, label) in enumerate(items):
        x = pad + i * (cw + gap)
        body.append(
            f'<rect x="{x}" y="42" width="{cw}" height="84" rx="10" fill="{CARD}" stroke="{EDGE}"/>'
            f'<text x="{x + 16}" y="82" fill="{PINK}" font-size="30" font-weight="700" '
            f'font-family="system-ui,sans-serif">{escape(num)}</text>'
            f'<text x="{x + 16}" y="108" fill="{MUTED}" font-size="12" '
            f'font-family="system-ui,sans-serif">{escape(label)}</text>')
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}" '
            'role="img" aria-label="xt-forge by the numbers">\n' + "\n".join(body) + "\n</svg>\n")


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "re-instrumentation.svg").write_text(instrumentation(), encoding="utf-8")
    (OUT / "by-the-numbers.svg").write_text(stats(), encoding="utf-8")
    (OUT / "re-evidence-ledger.svg").write_text(ledger(), encoding="utf-8")


if __name__ == "__main__":
    main()
