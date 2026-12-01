#!/usr/bin/env python3
"""Generate smooth, cohesive dark-slate SVG diagrams and animated GIFs for README.md.

Produces:
  - docs/assets/architecture-stack.svg
  - docs/assets/capabilities-bento.svg
  - docs/assets/benchmark-9tier.svg
  - docs/assets/hero-showcase.gif
  - docs/assets/re-workflow.gif
  - docs/assets/code-cve-workflow.gif
"""
from __future__ import annotations

from html import escape
from pathlib import Path
import subprocess
from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[1]
ASSETS = ROOT / "docs" / "assets"

# Comfortable dark-slate palette (smooth contrast, easy on the eyes)
PALETTE = {
    "bg": "#0a0c10",
    "surface": "#11141c",
    "surface_alt": "#161a24",
    "term": "#08090d",
    "border": "#1f2533",
    "border_hi": "#2d3548",
    "text": "#edf1f7",
    "muted": "#8b95ab",
    "dim": "#58627a",
    "coral": "#ff4d5a",
    "blue": "#60a5fa",
    "emerald": "#34d399",
    "amber": "#fbbf24",
    "violet": "#a78bfa",
}


def _font(family: str, size: int) -> ImageFont.FreeTypeFont:
    try:
        path = subprocess.check_output(["fc-match", "-f", "%{file}", family], text=True).strip()
        return ImageFont.truetype(path, size)
    except (OSError, subprocess.CalledProcessError):
        return ImageFont.load_default(size=size)


def _svg_wrap(title: str, w: int, h: int, body: str) -> str:
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" '
        f'viewBox="0 0 {w} {h}" role="img" aria-labelledby="title">\n'
        f'<title id="title">{escape(title)}</title>\n'
        f'<defs>\n'
        f'  <linearGradient id="bgGrad" x1="0" y1="0" x2="1" y2="1">\n'
        f'    <stop offset="0%" stop-color="#0b0d13"/>\n'
        f'    <stop offset="100%" stop-color="#090b10"/>\n'
        f'  </linearGradient>\n'
        f'  <linearGradient id="topGlow" x1="0" y1="0" x2="1" y2="0">\n'
        f'    <stop offset="0%" stop-color="#ff4d5a" stop-opacity="0.85"/>\n'
        f'    <stop offset="50%" stop-color="#60a5fa" stop-opacity="0.75"/>\n'
        f'    <stop offset="100%" stop-color="#34d399" stop-opacity="0.75"/>\n'
        f'  </linearGradient>\n'
        f'  <marker id="arrow" viewBox="0 0 10 10" refX="8" refY="5" '
        f'markerWidth="6" markerHeight="6" orient="auto">\n'
        f'    <path d="M 0 1 L 9 5 L 0 9 z" fill="#58627a"/>\n'
        f'  </marker>\n'
        f'</defs>\n'
        f'<rect width="{w}" height="{h}" rx="18" fill="url(#bgGrad)" stroke="#1f2533"/>\n'
        f'<rect x="24" y="1" width="{w - 48}" height="2" rx="1" fill="url(#topGlow)"/>\n'
        f'{body}\n'
        f'</svg>\n'
    )


def build_architecture_svg() -> str:
    w, h = 1040, 470
    parts: list[str] = [
        '<g font-family="Inter, system-ui, -apple-system, sans-serif">',
        '<text x="36" y="42" fill="#edf1f7" font-size="18" font-weight="700">Architecture · Three-Layer Local Workbench</text>',
        '<text x="36" y="64" fill="#8b95ab" font-size="13">Zero-dependency Python orchestration paired with compiled Rust and Go engines</text>',
    ]

    # Layer 1: Clients
    parts.append('<rect x="36" y="88" width="968" height="66" rx="12" fill="#11141c" stroke="#1f2533"/>')
    parts.append('<text x="56" y="114" fill="#8b95ab" font-size="11" font-weight="700" letter-spacing="1">CLIENTS &amp; HARNESSES</text>')
    clients = [("CLI / Scripts", "#60a5fa"), ("Claude Code", "#a78bfa"), ("OpenCode", "#34d399"), ("Codex / Cursor", "#fbbf24"), ("Any Stdio MCP Client", "#ff4d5a")]
    cx = 56
    for label, col in clients:
        pw = len(label) * 7.6 + 26
        parts.append(f'<rect x="{cx}" y="124" width="{pw:.0f}" height="22" rx="11" fill="#161a24" stroke="#262d3f"/>')
        parts.append(f'<circle cx="{cx + 11}" cy="135" r="3" fill="{col}"/>')
        parts.append(f'<text x="{cx + 20}" y="139" fill="#edf1f7" font-size="11" font-weight="600">{escape(label)}</text>')
        cx += int(pw) + 10

    # Arrow 1 -> 2
    parts.append('<line x1="520" y1="154" x2="520" y2="180" stroke="#58627a" stroke-width="1.5" marker-end="url(#arrow)"/>')

    # Layer 2: --meta Gateway
    parts.append('<rect x="36" y="182" width="968" height="84" rx="12" fill="#11141c" stroke="#2a3247"/>')
    parts.append('<text x="56" y="208" fill="#ff4d5a" font-size="11" font-weight="700" letter-spacing="1">SUB-1KB --META MCP GATEWAY (GO HUB · 1,384 B / 346 TOKENS)</text>')
    prims = [
        ("xt_discover", "Ranked local + upstream search", "#60a5fa"),
        ("xt_schema", "Lazy JSON-RPC schema fetch", "#34d399"),
        ("xt_call", "Crash-safe journaled execution", "#fbbf24"),
        ("xt_batch", "Parallel read-only fan-out", "#a78bfa"),
    ]
    px = 56
    for name, desc, col in prims:
        parts.append(f'<rect x="{px}" y="220" width="224" height="34" rx="8" fill="#08090d" stroke="#1f2533"/>')
        parts.append(f'<text x="{px + 12}" y="236" fill="{col}" font-family="JetBrains Mono, monospace" font-size="12" font-weight="700">{name}</text>')
        parts.append(f'<text x="{px + 12}" y="249" fill="#8b95ab" font-size="10">{escape(desc)}</text>')
        px += 234

    # Arrows 2 -> 3
    for ax in (192, 520, 848):
        parts.append(f'<line x1="{ax}" y1="266" x2="{ax}" y2="292" stroke="#58627a" stroke-width="1.5" marker-end="url(#arrow)"/>')

    # Layer 3: 3 Engines
    engines = [
        ("RUST ENGINE · xtforge-native", "#ff4d5a", [
            "SQLite FTS5 hybrid recall &amp; memory",
            "Multi-lang AST symbol &amp; call graphs",
            "memmap2 streaming ELF/PE/Mach-O",
            "Normalized diff &amp; secret scanner",
        ]),
        ("PYTHON 3.11+ · xtforge.core", "#60a5fa", [
            "BinaryView 64-bit multi-GB reader",
            "re consts, re diff, re deep-elf, pdb",
            "AST correctness audit &amp; dispatch trace",
            "Keyless OSV CVE scan &amp; .xtbak patches",
        ]),
        ("EXTERNAL BRIDGES · Lazy Stdio/HTTP", "#34d399", [
            "IDA Pro (ida-pro-mcp / idalib / idat64)",
            "Ghidra headless / HTTP + Borer lifter",
            "rizin / gdb-mi / lldb / Frida trace",
            "SHA-256 trust-pinned MCP upstreams",
        ]),
    ]
    ex = 36
    for title, col, rows in engines:
        parts.append(f'<rect x="{ex}" y="294" width="310" height="146" rx="12" fill="#11141c" stroke="#1f2533"/>')
        parts.append(f'<text x="{ex + 18}" y="320" fill="{col}" font-size="11" font-weight="700" letter-spacing="0.8">{title}</text>')
        ry = 344
        for row in rows:
            parts.append(f'<circle cx="{ex + 22}" cy="{ry - 4}" r="2.5" fill="{col}"/>')
            parts.append(f'<text x="{ex + 32}" y="{ry}" fill="#edf1f7" font-size="12">{row}</text>')
            ry += 24
        ex += 329

    parts.append("</g>")
    return _svg_wrap("XT-Forge Three-Layer Architecture", w, h, "\n".join(parts))


def build_capabilities_bento_svg() -> str:
    w, h = 1040, 420
    parts: list[str] = [
        '<g font-family="Inter, system-ui, -apple-system, sans-serif">',
        '<text x="36" y="42" fill="#edf1f7" font-size="18" font-weight="700">Core Capabilities</text>',
        '<text x="36" y="64" fill="#8b95ab" font-size="13">Four integrated toolchains designed for deterministic, token-bounded workflows</text>',
    ]
    cards = [
        (
            "01 · NATIVE &amp; MULTI-GB RE",
            "Binary Analysis &amp; Diffing",
            "#ff4d5a",
            "64-bit BinaryView streams 5+ GiB images without OOM. Windowed disasm, anchor xrefs, and constant checks.",
            "re overview · re anchors · re slice · re consts · re diff",
        ),
        (
            "02 · SOURCE INTELLIGENCE",
            "AST Call-Graphs &amp; Auditing",
            "#60a5fa",
            "Replace multi-turn grep loops with import-resolved callers, dispatch-table tracing, and AST bug audits.",
            "code graph · code callers · code trace · code audit",
        ),
        (
            "03 · SUPPLY CHAIN",
            "Keyless CVE &amp; Remediation",
            "#34d399",
            "Resolve lockfiles, query OSV advisories with zero API keys, and apply guarded bumps with .xtbak rollback.",
            "re deps · re vulns · re cve-info · re remediate",
        ),
        (
            "04 · AGENT GATEWAY",
            "Sub-1KB MCP Routing",
            "#a78bfa",
            "Compress 200+ tool schemas into 4 primitives (1,384 B). Trust-pin upstreams and recover dropped calls.",
            "xt-forge --meta · mcp connect · xt_discover · xt_batch",
        ),
    ]
    positions = [(36, 86), (532, 86), (36, 248), (532, 248)]
    for (tag, title, col, desc, cmds), (x, y) in zip(cards, positions):
        parts.append(f'<rect x="{x}" y="{y}" width="472" height="144" rx="14" fill="#11141c" stroke="#1f2533"/>')
        parts.append(f'<text x="{x + 22}" y="{y + 28}" fill="{col}" font-size="11" font-weight="700" letter-spacing="0.9">{tag}</text>')
        parts.append(f'<text x="{x + 22}" y="{y + 52}" fill="#edf1f7" font-size="16" font-weight="700">{title}</text>')
        # Wrap cleanly at ~58 chars so text never approaches the right border
        words = desc.split()
        line1, line2 = [], []
        on_second = False
        for word in words:
            if not on_second and len(" ".join(line1 + [word])) <= 58:
                line1.append(word)
            else:
                on_second = True
                line2.append(word)
        parts.append(f'<text x="{x + 22}" y="{y + 76}" fill="#8b95ab" font-size="12">{escape(" ".join(line1))}</text>')
        parts.append(f'<text x="{x + 22}" y="{y + 93}" fill="#8b95ab" font-size="12">{escape(" ".join(line2))}</text>')
        parts.append(f'<rect x="{x + 22}" y="{y + 108}" width="428" height="24" rx="6" fill="#08090d" stroke="#1a202e"/>')
        parts.append(f'<text x="{x + 32}" y="{y + 124}" fill="{col}" font-family="JetBrains Mono, monospace" font-size="11">{escape(cmds)}</text>')

    parts.append("</g>")
    return _svg_wrap("XT-Forge Core Capabilities", w, h, "\n".join(parts))


def build_benchmark_svg() -> str:
    w, h = 1040, 390
    parts: list[str] = [
        '<g font-family="Inter, system-ui, -apple-system, sans-serif">',
        '<text x="36" y="42" fill="#edf1f7" font-size="18" font-weight="700">9-Tier Benchmark · 45 Live Runs per Arm</text>',
        '<text x="36" y="64" fill="#8b95ab" font-size="13">Standalone XT-Forge vs Hybrid (XT-Forge + REA) vs Raw REA (3.5 MB catalog)</text>',
    ]

    # Top overall summary bars
    arms = [
        ("Standalone XT-Forge (Arm C)", 93.3, "42 / 45", "#34d399"),
        ("XT-Forge + REA (Arm B)", 75.6, "34 / 45", "#60a5fa"),
        ("Raw REA (Arm A)", 22.2, "10 / 45", "#ff4d5a"),
    ]
    by = 88
    for label, pct, ratio, col in arms:
        parts.append(f'<text x="36" y="{by + 16}" fill="#edf1f7" font-size="13" font-weight="600">{escape(label)}</text>')
        parts.append(f'<rect x="260" y="{by + 2}" width="640" height="20" rx="10" fill="#161a24"/>')
        bw = max(12, int(640 * pct / 100.0))
        parts.append(f'<rect x="260" y="{by + 2}" width="{bw}" height="20" rx="10" fill="{col}"/>')
        parts.append(f'<text x="916" y="{by + 17}" fill="{col}" font-family="JetBrains Mono, monospace" font-size="13" font-weight="700">{pct:.1f}% ({ratio})</text>')
        by += 32

    # Per-tier grid (T1..T9)
    tiers = [
        ("T1 Find", 0, 2, 3),
        ("T2 Fix", 3, 3, 5),
        ("T3 Recover", 1, 5, 4),
        ("T4 Defects", 0, 5, 5),
        ("T5 Trace", 4, 5, 5),
        ("T6 Bin Diff", 1, 4, 5),
        ("T7 Decompile", 1, 5, 5),
        ("T8 Auth Diff", 0, 3, 5),
        ("T9 C++ RTTI", 0, 2, 5),
    ]
    tx = 36
    ty = 205
    cw = 100
    parts.append('<text x="36" y="196" fill="#8b95ab" font-size="11" font-weight="700" letter-spacing="0.9">PASSES PER TIER (OUT OF 5)</text>')
    for name, a, b, c in tiers:
        parts.append(f'<rect x="{tx}" y="{ty}" width="{cw}" height="148" rx="10" fill="#11141c" stroke="#1f2533"/>')
        parts.append(f'<text x="{tx + cw / 2}" y="{ty + 22}" text-anchor="middle" fill="#edf1f7" font-size="11" font-weight="700">{name}</text>')
        # 3 vertical mini-bars
        bars = [(a, "#ff4d5a", "A"), (b, "#60a5fa", "B"), (c, "#34d399", "C")]
        bx = tx + 18
        base_y = ty + 114
        max_h = 72
        for val, col, tag in bars:
            bh = int(max_h * val / 5.0)
            parts.append(f'<rect x="{bx}" y="{base_y - max_h}" width="16" height="{max_h}" rx="4" fill="#161a24"/>')
            if bh > 0:
                parts.append(f'<rect x="{bx}" y="{base_y - bh}" width="16" height="{bh}" rx="4" fill="{col}"/>')
            parts.append(f'<text x="{bx + 8}" y="{base_y + 15}" text-anchor="middle" fill="#8b95ab" font-family="JetBrains Mono, monospace" font-size="10">{tag}:{val}</text>')
            bx += 24
        tx += cw + 8

    parts.append("</g>")
    return _svg_wrap("XT-Forge 9-Tier Benchmark Comparison", w, h, "\n".join(parts))


def _rounded_rect(draw: ImageDraw.ImageDraw, xy: tuple[int, int, int, int], r: int, fill: str, outline: str | None = None) -> None:
    draw.rounded_rectangle(xy, radius=r, fill=fill, outline=outline, width=1)


def _render_terminal_player(
    out_path: Path,
    scenes: list[tuple[str, str, list[tuple[str, str]], str]],
    width: int = 1040,
    height: int = 520,
) -> None:
    """Render a smooth, comfy multi-tab animated terminal GIF."""
    f_title = _font("Inter:style=Bold", 14)
    f_tab = _font("JetBrains Mono:style=Bold", 12)
    f_cmd = _font("JetBrains Mono:style=Bold", 14)
    f_mono = _font("JetBrains Mono", 13)
    f_small = _font("JetBrains Mono", 11)

    icon = None
    icon_p = ASSETS / "xtforge-icon.png"
    if icon_p.is_file():
        with Image.open(icon_p) as im:
            icon = im.convert("RGBA").resize((24, 24), Image.Resampling.LANCZOS)

    frames: list[Image.Image] = []
    durations: list[int] = []

    for s_idx, (tab_label, cmd, lines, footer_note) in enumerate(scenes):
        # Animate command typing in 3 steps + progressive line reveal
        total_steps = len(lines) + 3
        for step in range(total_steps):
            img = Image.new("RGB", (width, height), PALETTE["bg"])
            draw = ImageDraw.Draw(img)

            # Outer card
            _rounded_rect(draw, (14, 14, width - 14, height - 14), 16, PALETTE["surface"], PALETTE["border"])

            # Top header bar
            if icon:
                img.paste(icon, (32, 28), icon)
            draw.text((66, 31), "xt-forge", font=f_title, fill=PALETTE["text"])
            draw.text((138, 33), "v0.4.8", font=f_small, fill=PALETTE["muted"])

            # Tabs
            tx = 230
            for idx, (lbl, _, _, _) in enumerate(scenes):
                tw = int(f_tab.getlength(lbl)) + 26
                active = idx == s_idx
                fill = "#1c151b" if active else PALETTE["surface_alt"]
                outline = PALETTE["coral"] if active else PALETTE["border"]
                tcol = PALETTE["text"] if active else PALETTE["muted"]
                _rounded_rect(draw, (tx, 26, tx + tw, 54), 8, fill, outline)
                draw.text((tx + 13, 33), lbl, font=f_tab, fill=tcol)
                tx += tw + 10

            # Terminal inner pane
            _rounded_rect(draw, (30, 70, width - 30, height - 56), 12, PALETTE["term"], PALETTE["border"])

            # Traffic lights
            for i, c in enumerate(("#ff5f56", "#ffbd2e", "#27c93f")):
                draw.ellipse((46 + i * 18, 86, 56 + i * 18, 96), fill=c)

            # Command typing
            if step == 0:
                shown_cmd = cmd[: max(8, len(cmd) // 3)]
            elif step == 1:
                shown_cmd = cmd[: max(16, (2 * len(cmd)) // 3)]
            else:
                shown_cmd = cmd

            draw.text((46, 114), "$", font=f_cmd, fill=PALETTE["coral"])
            draw.text((64, 114), shown_cmd, font=f_cmd, fill=PALETTE["text"])
            if step < 2:
                cx = 64 + int(f_cmd.getlength(shown_cmd)) + 3
                draw.rectangle((cx, 116, cx + 8, 132), fill=PALETTE["coral"])

            # Output lines
            visible_lines = max(0, step - 1)
            ly = 152
            for l_text, l_col in lines[:visible_lines]:
                draw.text((46, ly), l_text, font=f_mono, fill=PALETTE.get(l_col, PALETTE["text"]))
                ly += 26

            # Footer status bar
            draw.text((34, height - 42), footer_note, font=f_small, fill=PALETTE["muted"])
            draw.text((width - 180, height - 42), "100% local · zero-bloat", font=f_small, fill=PALETTE["dim"])

            frames.append(img.convert("P", palette=Image.Palette.ADAPTIVE, colors=128))
            if step < 2:
                durations.append(160)
            elif step < total_steps - 1:
                durations.append(180)
            else:
                durations.append(1600)

    frames[0].save(
        out_path,
        save_all=True,
        append_images=frames[1:],
        duration=durations,
        loop=0,
        optimize=True,
    )


def build_comfy_banner_svg() -> str:
    """Render a sleek, ComfyUI-inspired dark-slate hero banner with live node-graph preview."""
    w, h = 1040, 310
    parts: list[str] = [
        '<g font-family="Inter, system-ui, -apple-system, sans-serif">',
        # Window chrome bar
        '<rect x="1" y="1" width="1038" height="36" rx="18" fill="#11141c"/>',
        '<rect x="1" y="20" width="1038" height="18" fill="#11141c"/>',
        '<line x1="1" y1="38" x2="1039" y2="38" stroke="#1f2533"/>',
        '<circle cx="24" cy="20" r="5" fill="#ff5f56"/>',
        '<circle cx="42" cy="20" r="5" fill="#ffbd2e"/>',
        '<circle cx="60" cy="20" r="5" fill="#27c93f"/>',
        '<text x="84" y="24" fill="#8b95ab" font-family="JetBrains Mono, monospace" font-size="11">xt-forge · workbench · v0.4.8-Damascus</text>',
        '<rect x="900" y="10" width="118" height="20" rx="10" fill="#161a24" stroke="#262d3f"/>',
        '<circle cx="914" cy="20" r="3.5" fill="#34d399"/>',
        '<text x="924" y="24" fill="#edf1f7" font-family="JetBrains Mono, monospace" font-size="10" font-weight="700">RUST + GO READY</text>',
        # Left hero column
        '<text x="42" y="96" fill="#edf1f7" font-size="38" font-weight="800" letter-spacing="-0.5">xt-forge</text>',
        '<text x="42" y="126" fill="#8b95ab" font-size="15">Local agent workbench for multi-GB reverse engineering,</text>',
        '<text x="42" y="148" fill="#8b95ab" font-size="15">AST call-graph auditing, CVE intel &amp; sub-1KB MCP routing.</text>',
    ]

    pills = [
        ("93.3% Pass", "#34d399"),
        ("1.35 KB --meta", "#60a5fa"),
        ("5+ GiB BinaryView", "#ff4d5a"),
    ]
    px = 42
    for lbl, col in pills:
        pw = int(len(lbl) * 7.2 + 28)
        parts.append(f'<rect x="{px}" y="174" width="{pw}" height="28" rx="14" fill="#11141c" stroke="#262d3f"/>')
        parts.append(f'<circle cx="{px + 13}" cy="188" r="3.5" fill="{col}"/>')
        parts.append(f'<text x="{px + 23}" y="192" fill="#edf1f7" font-family="JetBrains Mono, monospace" font-size="11" font-weight="600">{escape(lbl)}</text>')
        px += pw + 12

    # Bottom mini command bar
    parts.append('<rect x="42" y="226" width="460" height="44" rx="10" fill="#08090d" stroke="#1f2533"/>')
    parts.append('<text x="58" y="253" fill="#ff4d5a" font-family="JetBrains Mono, monospace" font-size="13" font-weight="700">$</text>')
    parts.append('<text x="74" y="253" fill="#edf1f7" font-family="JetBrains Mono, monospace" font-size="13">xt-forge --meta  # 4 primitives · 346 tokens</text>')

    # Right ComfyUI-style node graph canvas
    parts.append('<rect x="530" y="56" width="474" height="224" rx="14" fill="#08090d" stroke="#1f2533"/>')
    # Subtle dot grid
    for gx in range(550, 995, 24):
        for gy in range(74, 270, 24):
            parts.append(f'<circle cx="{gx}" cy="{gy}" r="1" fill="#1b2130"/>')

    # Bezier node wires
    parts.append('<path d="M 672 126 C 705 126, 700 164, 728 164" fill="none" stroke="#60a5fa" stroke-width="2.2"/>')
    parts.append('<path d="M 672 214 C 705 214, 700 182, 728 182" fill="none" stroke="#ff4d5a" stroke-width="2.2"/>')
    parts.append('<path d="M 862 173 C 884 173, 884 173, 902 173" fill="none" stroke="#34d399" stroke-width="2.2"/>')

    # Node 1: Source AST
    parts.append('<rect x="548" y="88" width="124" height="68" rx="10" fill="#11141c" stroke="#263148"/>')
    parts.append('<rect x="548" y="88" width="124" height="22" rx="10" fill="#162033"/>')
    parts.append('<text x="560" y="103" fill="#60a5fa" font-size="10" font-weight="700">SOURCE AST</text>')
    parts.append('<text x="560" y="128" fill="#edf1f7" font-family="JetBrains Mono, monospace" font-size="10">code graph</text>')
    parts.append('<text x="560" y="144" fill="#8b95ab" font-family="JetBrains Mono, monospace" font-size="10">code audit</text>')
    parts.append('<circle cx="672" cy="126" r="4.5" fill="#60a5fa" stroke="#08090d" stroke-width="1.5"/>')

    # Node 2: BinaryView
    parts.append('<rect x="548" y="176" width="124" height="68" rx="10" fill="#11141c" stroke="#3b2329"/>')
    parts.append('<rect x="548" y="176" width="124" height="22" rx="10" fill="#261318"/>')
    parts.append('<text x="560" y="191" fill="#ff4d5a" font-size="10" font-weight="700">MULTI-GB RE</text>')
    parts.append('<text x="560" y="216" fill="#edf1f7" font-family="JetBrains Mono, monospace" font-size="10">re consts</text>')
    parts.append('<text x="560" y="232" fill="#8b95ab" font-family="JetBrains Mono, monospace" font-size="10">re anchors</text>')
    parts.append('<circle cx="672" cy="214" r="4.5" fill="#ff4d5a" stroke="#08090d" stroke-width="1.5"/>')

    # Node 3: Go --meta Hub
    parts.append('<rect x="728" y="132" width="134" height="82" rx="10" fill="#11141c" stroke="#2d3548"/>')
    parts.append('<rect x="728" y="132" width="134" height="22" rx="10" fill="#1b1829"/>')
    parts.append('<text x="740" y="147" fill="#a78bfa" font-size="10" font-weight="700">GO --META HUB</text>')
    parts.append('<text x="740" y="170" fill="#edf1f7" font-family="JetBrains Mono, monospace" font-size="10">xt_discover</text>')
    parts.append('<text x="740" y="185" fill="#edf1f7" font-family="JetBrains Mono, monospace" font-size="10">xt_call</text>')
    parts.append('<text x="740" y="200" fill="#8b95ab" font-family="JetBrains Mono, monospace" font-size="10">1,384 B schema</text>')
    parts.append('<circle cx="728" cy="164" r="4.5" fill="#60a5fa" stroke="#08090d" stroke-width="1.5"/>')
    parts.append('<circle cx="728" cy="182" r="4.5" fill="#ff4d5a" stroke="#08090d" stroke-width="1.5"/>')
    parts.append('<circle cx="862" cy="173" r="4.5" fill="#34d399" stroke="#08090d" stroke-width="1.5"/>')

    # Node 4: Verified Output
    parts.append('<rect x="902" y="136" width="88" height="74" rx="10" fill="#11141c" stroke="#1e3a2f"/>')
    parts.append('<rect x="902" y="136" width="88" height="22" rx="10" fill="#102920"/>')
    parts.append('<text x="914" y="151" fill="#34d399" font-size="10" font-weight="700">VERIFIED</text>')
    parts.append('<text x="914" y="175" fill="#edf1f7" font-family="JetBrains Mono, monospace" font-size="10">JSON/CLI</text>')
    parts.append('<text x="914" y="191" fill="#8b95ab" font-family="JetBrains Mono, monospace" font-size="10">.xtbak</text>')
    parts.append('<circle cx="902" cy="173" r="4.5" fill="#34d399" stroke="#08090d" stroke-width="1.5"/>')

    parts.append("</g>")
    return _svg_wrap("XT-Forge Comfy Studio Banner", w, h, "\n".join(parts))


def build_mcp_compression_svg() -> str:
    """Visual comparison of Raw 229-tool MCP schema vs xt-forge --meta gateway."""
    w, h = 1040, 250
    parts: list[str] = [
        '<g font-family="Inter, system-ui, -apple-system, sans-serif">',
        '<text x="36" y="42" fill="#edf1f7" font-size="18" font-weight="700">Sub-1KB MCP Schema Compression (99.96% Reduction)</text>',
        '<text x="36" y="64" fill="#8b95ab" font-size="13">Upfront prompt context consumed by tools/list before the first user turn</text>',
        # Raw REA bar
        '<text x="36" y="106" fill="#edf1f7" font-size="13" font-weight="600">Raw 229-Tool MCP Catalog</text>',
        '<rect x="260" y="90" width="540" height="22" rx="11" fill="#161a24"/>',
        '<rect x="260" y="90" width="540" height="22" rx="11" fill="#ff4d5a"/>',
        '<text x="816" y="106" fill="#ff4d5a" font-family="JetBrains Mono, monospace" font-size="13" font-weight="700">3,505 KB (~875K tokens)</text>',
        # xt-forge Go --meta bar
        '<text x="36" y="148" fill="#edf1f7" font-size="13" font-weight="600">xt-forge --meta (Go Hub)</text>',
        '<rect x="260" y="132" width="540" height="22" rx="11" fill="#161a24"/>',
        '<rect x="260" y="132" width="14" height="22" rx="7" fill="#34d399"/>',
        '<text x="816" y="148" fill="#34d399" font-family="JetBrains Mono, monospace" font-size="13" font-weight="700">1,384 B (346 tokens)</text>',
        # Footer pills
        '<rect x="36" y="178" width="968" height="44" rx="10" fill="#11141c" stroke="#1f2533"/>',
        '<text x="56" y="205" fill="#8b95ab" font-family="JetBrains Mono, monospace" font-size="12">4 Primitives:  xt_discover (search)  ·  xt_schema (lazy fetch)  ·  xt_call (idempotent)  ·  xt_batch (parallel)</text>',
        '</g>',
    ]
    return _svg_wrap("MCP Schema Compression", w, h, "\n".join(parts))


def build_multigb_streaming_svg() -> str:
    """Visual comparison of BinaryView 64-bit streaming RSS vs full-file read_bytes()."""
    w, h = 1040, 290
    parts: list[str] = [
        '<g font-family="Inter, system-ui, -apple-system, sans-serif">',
        '<text x="36" y="42" fill="#edf1f7" font-size="18" font-weight="700">Multi-GB BinaryView Streaming · Constant Bounded RSS</text>',
        '<text x="36" y="64" fill="#8b95ab" font-size="13">64-bit mmap + os.pread with Linux SEEK_DATA/SEEK_HOLE sparse zero-page skipping</text>',
        '<rect x="36" y="84" width="968" height="174" rx="12" fill="#11141c" stroke="#1f2533"/>',
        # Grid lines
        '<line x1="90" y1="115" x2="970" y2="115" stroke="#1b2130" stroke-dasharray="4 4"/>',
        '<line x1="90" y1="165" x2="970" y2="165" stroke="#1b2130" stroke-dasharray="4 4"/>',
        '<line x1="90" y1="215" x2="970" y2="215" stroke="#262d3f"/>',
        '<text x="48" y="119" fill="#8b95ab" font-family="JetBrains Mono, monospace" font-size="10">5 GiB</text>',
        '<text x="48" y="169" fill="#8b95ab" font-family="JetBrains Mono, monospace" font-size="10">2 GiB</text>',
        '<text x="48" y="219" fill="#34d399" font-family="JetBrains Mono, monospace" font-size="10">&lt;32 MB</text>',
        # Linear OOM curve (read_bytes)
        '<path d="M 110 212 L 320 185 L 540 150 L 760 112 L 950 96" fill="none" stroke="#ff4d5a" stroke-width="2.5" stroke-dasharray="6 4"/>',
        '<text x="580" y="122" fill="#ff4d5a" font-family="JetBrains Mono, monospace" font-size="11" font-weight="700">Path.read_bytes() -&gt; OOM</text>',
        # Flat BinaryView curve
        '<path d="M 110 213 L 320 212 L 540 212 L 760 211 L 950 211" fill="none" stroke="#34d399" stroke-width="3"/>',
        '<text x="680" y="202" fill="#34d399" font-family="JetBrains Mono, monospace" font-size="11" font-weight="700">xt-forge BinaryView (&lt;32 MB RSS)</text>',
        # X-axis labels
        '<text x="110" y="238" fill="#8b95ab" font-family="JetBrains Mono, monospace" font-size="11">100 MB</text>',
        '<text x="320" y="238" fill="#8b95ab" font-family="JetBrains Mono, monospace" font-size="11">1 GiB</text>',
        '<text x="540" y="238" fill="#8b95ab" font-family="JetBrains Mono, monospace" font-size="11">2.5 GiB</text>',
        '<text x="760" y="238" fill="#8b95ab" font-family="JetBrains Mono, monospace" font-size="11">4 GiB (64-bit)</text>',
        '<text x="920" y="238" fill="#8b95ab" font-family="JetBrains Mono, monospace" font-size="11">5 GiB</text>',
        '</g>',
    ]
    return _svg_wrap("Multi-GB BinaryView Streaming", w, h, "\n".join(parts))


def main() -> None:
    ASSETS.mkdir(parents=True, exist_ok=True)
    (ASSETS / "xtforge-comfy-banner.svg").write_text(build_comfy_banner_svg(), encoding="utf-8")
    (ASSETS / "mcp-token-compression.svg").write_text(build_mcp_compression_svg(), encoding="utf-8")
    (ASSETS / "multigb-streaming-chart.svg").write_text(build_multigb_streaming_svg(), encoding="utf-8")
    (ASSETS / "architecture-stack.svg").write_text(build_architecture_svg(), encoding="utf-8")
    (ASSETS / "capabilities-bento.svg").write_text(build_capabilities_bento_svg(), encoding="utf-8")
    (ASSETS / "benchmark-9tier.svg").write_text(build_benchmark_svg(), encoding="utf-8")

    _render_terminal_player(
        ASSETS / "hero-showcase.gif",
        [
            (
                "01 · MCP Gateway",
                "xt-forge --meta  # 1,384 B Go hub (99.96% schema cut)",
                [
                    ("tools/list -> 4 deterministic primitives (4 ms):", "text"),
                    ("  [1] xt_discover  Search local + upstream MCP catalogs", "blue"),
                    ("  [2] xt_schema    Fetch full JSON-RPC schema on demand", "emerald"),
                    ("  [3] xt_call      Crash-safe execution + idempotency key", "emerald"),
                    ("  [4] xt_batch     Concurrent read-only tool fan-out", "blue"),
                    ("  status: 0 upfront bloat · SHA-256 trust-pinned", "amber"),
                ],
                "MCP Gateway · 4 primitives · 346 tokens",
            ),
            (
                "02 · Multi-GB RE",
                "xt-forge re consts target.elf --header offsets.h --json",
                [
                    ("BinaryView: 64-bit mmap/pread (0 OOM on 5+ GiB images)", "text"),
                    ("  [PASS] IMAGE_BASE       0x100000  (PT_LOAD[0])", "emerald"),
                    ("  [PASS] TEXT_VMA         0x101000  (PT_LOAD[0])", "emerald"),
                    ("  [PASS] RODATA_VMA       0x200000  (PT_LOAD[1])", "emerald"),
                    ("  [FAIL] DOUBLE_BASE_ADDR 0x300000  -> double_base_addition", "coral"),
                    ("  caught double-basing bug before live offset patch", "amber"),
                ],
                "Reverse Engineering · BinaryView · re consts",
            ),
            (
                "03 · AST Audit",
                "xt-forge code audit src/ --json",
                [
                    ("Indexed 142 files in 38 ms (Rust AST + SQLite FTS5):", "text"),
                    ("  [HIGH] src/retry.py:44   off_by_one_boundary (< vs <=)", "coral"),
                    ("  [HIGH] src/cache.py:19   stale_cache_without_invalidation", "coral"),
                    ("  [WARN] src/math.py:88    floor_div_truncation (// vs /)", "amber"),
                    ("  [OK]   src/auth.py       0 defects across 12 functions", "emerald"),
                    ("  3 actionable defects returned with full function context", "blue"),
                ],
                "Source Intelligence · AST Audit · Rust core",
            ),
            (
                "04 · CVE Intel",
                "xt-forge re vulns . && xt-forge re remediate . --write",
                [
                    ("Keyless OSV query across go.mod & requirements.txt:", "text"),
                    ("  [HIGH] requests==2.25.0  GHSA-j8r2-6x86-q33q -> 2.32.3", "coral"),
                    ("  [MED]  urllib3==1.26.4   GHSA-34jh-p97f-mpxf -> 1.26.19", "amber"),
                    ("  backup: .xtbak created before manifest rewrite", "blue"),
                    ("  verified: 2 packages patched, 0 remaining advisories", "emerald"),
                ],
                "Supply Chain · Keyless OSV · Guarded Rollback",
            ),
        ],
    )

    _render_terminal_player(
        ASSETS / "re-workflow.gif",
        [
            (
                "01 · Overview",
                "xt-forge re overview ./stripped_engine.so --json",
                [
                    ('{"format": "ELF64", "arch": "x86_64", "stripped": true,', "text"),
                    (' "e_shnum": 0, "pt_dynamic": true, "packed": false,', "emerald"),
                    (' "mitigations": {"nx": true, "pie": true, "relro": "full"},', "blue"),
                    (' "note": "sectionless ELF parsed via PT_LOAD + PT_DYNAMIC"}', "amber"),
                ],
                "Sectionless & Stripped ELF Overview",
            ),
            (
                "02 · Anchors & Slice",
                'xt-forge re slice ./stripped_engine.so --target "auth_check" --bytes 48',
                [
                    ("Resolved RIP-relative lea string anchor -> 0x401a80:", "blue"),
                    ("  0x401a80: push rbp ; mov rbp, rsp", "text"),
                    ("  0x401a84: lea  rdi, [rip + 0x1e210]  ; \"token_expired\"", "emerald"),
                    ("  0x401a8b: imul eax, edx, 0x24924925  ; reciprocal / 7", "amber"),
                    ("  0x401a91: cmp  eax, 0x2a             ; 42", "text"),
                    ("  O(1) windowed slice completed in 14 ms", "emerald"),
                ],
                "O(1) Windowed Disassembly & Reciprocal Math",
            ),
        ],
        width=1040,
        height=440,
    )

    _render_terminal_player(
        ASSETS / "code-cve-workflow.gif",
        [
            (
                "01 · Call Graph",
                "xt-forge code callers authenticate src/ --json",
                [
                    ("Import-resolved production callers (decoys excluded):", "text"),
                    ("  def authenticate(token: str) -> bool  [src/auth.py:12]", "blue"),
                    ("    <- dispatch_request()               [src/router.py:48]", "emerald"),
                    ("    <- verify_webhook_sig()             [src/hooks.py:21]", "emerald"),
                    ("  skipped: 4 test mocks, 2 docstring mentions", "muted"),
                ],
                "Import-Resolved Production Callers",
            ),
            (
                "02 · Guarded Patch",
                "xt-forge re remediate ./requirements.txt --write",
                [
                    ("Dry-run diff verified against OSV fixed versions:", "text"),
                    ("  - requests==2.25.0  ->  + requests==2.32.3", "emerald"),
                    ("  - urllib3==1.26.4   ->  + urllib3==1.26.19", "emerald"),
                    ("  saved rollback snapshot: requirements.txt.xtbak", "blue"),
                    ("  re-scan: 0 known vulnerabilities remaining", "emerald"),
                ],
                "Keyless OSV Remediation with .xtbak Backup",
            ),
        ],
        width=1040,
        height=440,
    )

    print("Generated all README media assets in", ASSETS)


if __name__ == "__main__":
    main()
