"""Multi-language domain comprehension & scaffolding (Roblox Studio, Godot, UI, Backends, RE)."""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from .parse import LANG_BY_EXT, symbols as parse_symbols

_SKIP_DIRS = {".git", ".venv", "node_modules", "target", "dist", "build", "__pycache__"}

_DOMAIN_TYPES = ("game_roblox", "game_godot", "ui_frontend", "game_backend", "re_binary")


def _detect_file_domain(path: Path, text_head: str) -> str:
    ext = path.suffix.lower()
    low_path = str(path).lower()
    if path.name == "default.project.json" or ext in (".luau", ".lua"):
        if any(k in text_head for k in ("game:GetService", "ReplicatedStorage", "RemoteEvent", "Instance.new", "script.Parent")):
            return "game_roblox"
        if "startergui" in low_path or "screengui" in text_head.lower():
            return "ui_frontend"
        return "game_roblox" if ext == ".luau" else "game_backend"
    if path.name == "project.godot" or ext in (".gd", ".tscn", ".tres"):
        if "Control" in text_head or "ui" in low_path:
            return "ui_frontend"
        return "game_godot"
    if ext in (".tsx", ".jsx", ".svelte", ".vue", ".css", ".html"):
        return "ui_frontend"
    if ext in (".exe", ".dll", ".so", ".dylib", ".elf", ".fv", ".bin"):
        return "re_binary"
    return "game_backend"


def comprehend_project(root: str | Path = ".", *, max_files: int = 300) -> dict[str, Any]:
    """Analyze a multi-language workspace by domain (`game_roblox`, `game_godot`, `ui_frontend`, `game_backend`, `re_binary`)."""
    base = Path(root).resolve()
    if not base.exists():
        return {"ok": False, "error": f"path_not_found: {base}"}

    domains: dict[str, int] = {d: 0 for d in _DOMAIN_TYPES}
    languages: dict[str, int] = {}
    roblox_remotes: list[str] = []
    godot_signals: list[str] = []
    godot_nodes: list[str] = []
    total_symbols = 0
    files_scanned = 0

    for p in base.rglob("*"):
        if files_scanned >= max_files:
            break
        if any(part in _SKIP_DIRS for part in p.parts) or not p.is_file():
            continue
        ext = p.suffix.lower()
        lang = LANG_BY_EXT.get(ext)
        if not lang and p.name not in ("project.godot", "default.project.json"):
            continue
        files_scanned += 1
        if lang:
            languages[lang] = languages.get(lang, 0) + 1

        try:
            head = p.read_text(encoding="utf-8", errors="replace")[:8192]
        except OSError:
            head = ""
        dom = _detect_file_domain(p, head)
        domains[dom] = domains.get(dom, 0) + 1

        if lang in ("luau", "gdscript", "godot_scene", "csharp", "python", "go", "rust", "typescript"):
            sym_res = parse_symbols(p)
            syms = sym_res.get("symbols", [])
            total_symbols += len(syms)
            if lang == "gdscript":
                for s in syms:
                    if s["kind"] == "signal":
                        godot_signals.append(f"{p.name}:{s['name']}")
            elif lang == "godot_scene":
                for s in syms:
                    if s["kind"] == "node":
                        godot_nodes.append(f"{p.name}:{s['name']}")
            elif lang == "luau":
                for m in re.findall(r'Instance\.new\(\s*["\'](RemoteEvent|RemoteFunction)["\']\s*\)', head):
                    roblox_remotes.append(f"{p.name}:{m}")

    primary_domain = max(domains.items(), key=lambda kv: kv[1])[0] if files_scanned else "unknown"
    return {
        "ok": True,
        "root": str(base),
        "files_scanned": files_scanned,
        "total_symbols": total_symbols,
        "primary_domain": primary_domain,
        "domains": {k: v for k, v in domains.items() if v > 0},
        "languages": languages,
        "roblox_remotes": roblox_remotes[:30],
        "godot_signals": godot_signals[:30],
        "godot_nodes": godot_nodes[:30],
    }


def scaffold_domain(kind: str, out_dir: str | Path, *, name: str = "app") -> dict[str, Any]:
    """Generate clean starter files for `game_roblox`, `game_godot`, `ui_frontend`, or `game_backend`."""
    dst = Path(out_dir)
    dst.mkdir(parents=True, exist_ok=True)
    created: list[str] = []

    if kind == "game_roblox":
        (dst / "default.project.json").write_text(
            f'{{\n  "name": "{name}",\n  "tree": {{\n    "$className": "DataModel",\n'
            f'    "ReplicatedStorage": {{ "$path": "src/shared" }},\n'
            f'    "ServerScriptService": {{ "$path": "src/server" }},\n'
            f'    "StarterPlayer": {{ "StarterPlayerScripts": {{ "$path": "src/client" }} }}\n  }}\n}}\n',
            encoding="utf-8",
        )
        for sub in ("src/shared", "src/server", "src/client"):
            (dst / sub).mkdir(parents=True, exist_ok=True)
        (dst / "src/shared/Remotes.luau").write_text(
            "--!strict\nlocal ReplicatedStorage = game:GetService(\"ReplicatedStorage\")\nreturn {}\n",
            encoding="utf-8",
        )
        (dst / "src/server/Main.server.luau").write_text(
            "--!strict\nlocal ReplicatedStorage = game:GetService(\"ReplicatedStorage\")\nprint(\"Server ready\")\n",
            encoding="utf-8",
        )
        created = ["default.project.json", "src/shared/Remotes.luau", "src/server/Main.server.luau"]
    elif kind == "game_godot":
        (dst / "project.godot").write_text(f'config_version=5\n\n[application]\nconfig/name="{name}"\n', encoding="utf-8")
        (dst / "scripts").mkdir(parents=True, exist_ok=True)
        (dst / "scripts/main.gd").write_text(
            "class_name MainController\nextends Node2D\n\nsignal state_changed(new_state: String)\n\nfunc _ready() -> void:\n\tpass\n",
            encoding="utf-8",
        )
        created = ["project.godot", "scripts/main.gd"]
    elif kind == "ui_frontend":
        (dst / "App.tsx").write_text(
            f"export function {name.capitalize()}View() {{\n  return <main><h1>{name}</h1></main>;\n}}\n",
            encoding="utf-8",
        )
        created = ["App.tsx"]
    elif kind == "game_backend":
        (dst / "server.py").write_text(
            "from http.server import BaseHTTPRequestHandler, HTTPServer\n\nclass Handler(BaseHTTPRequestHandler):\n    pass\n",
            encoding="utf-8",
        )
        created = ["server.py"]
    else:
        return {"ok": False, "error": f"unknown scaffold kind: {kind} (expected game_roblox|game_godot|ui_frontend|game_backend)"}

    return {"ok": True, "kind": kind, "out_dir": str(dst), "files": created}
