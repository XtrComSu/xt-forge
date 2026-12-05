"""Route, phone, compress, and meta CLI handlers."""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

from .common import _out, _store


def cmd_route(args):
    from ..core.route import bookmarks
    from ..core.route import tools as routetools
    from ..core.route import shortcuts
    verb = args.route_verb
    if verb == "resolve":
        st = _store(args)
        try:
            res = bookmarks.resolve(args.query, st)
        finally:
            st.close()
        lines = [f"{c['path']} (conf {c['confidence']:.2f}"
                 f"{'' if c['exists'] else ', missing'})"
                 for c in res.get("data", {}).get("candidates", [])]
        return _out(args, res, "\n".join(lines))
    if verb == "tree":
        return _out(args, routetools.route_tree(args.path, args.depth, args.max))
    if verb == "find":
        return _out(args, routetools.route_find(args.path, name=args.name,
                                                regex=args.regex, type_=args.type,
                                                min_size=args.min_size,
                                                limit=args.limit))
    if verb == "grep":
        if getattr(args, "rank", False):
            from pathlib import Path
            from ..core.route import pack as packmod
            ranked = packmod.rank_lines(Path(args.path or "."),
                                        args.pattern or "",
                                        limit=args.limit, glob=args.glob)
            return _out(args, {"root": args.path or ".", "pattern": args.pattern,
                               "count": len(ranked), "matches": ranked},
                        "\n".join(f"{m['score']:>5} {m['path']}:{m['line']} "
                                  f"{m['text']}" for m in ranked))
        return _out(args, routetools.route_grep(args.path, args.pattern,
                                                glob=args.glob,
                                                context=args.context,
                                                limit=args.limit))
    if verb == "peek":
        return _out(args, routetools.route_peek(args.path, mode=args.mode,
                                                start=args.start, count=args.count))
    if verb == "du":
        return _out(args, routetools.route_du(args.path, top=args.top))
    if verb == "recent":
        roots = args.paths or ([args.path] if args.path else ["."])
        return _out(args, routetools.route_recent(roots, args.minutes, args.limit))
    if verb == "where":
        target = args.name or args.path
        if not target:
            return _out(args, {"ok": False, "err": "route where requires a filename"},
                        "route where requires a filename", code=2)
        return _out(args, routetools.route_where(target, limit=args.limit))
    if verb == "index":
        roots = args.paths or ([args.path] if args.path else ["."])
        return _out(args, routetools.build_index(roots))
    if verb in {"context", "batch-peek", "errors"}:
        return _cmd_route_shortcut(args, shortcuts)
    return 1


def _cmd_route_shortcut(args, shortcuts):
    if args.route_verb == "context":
        query = (getattr(args, "query", None) or "").strip()
        if query:
            # Query-aware packing: spend the budget on the lines that answer.
            from ..core.route import pack as packmod
            result = packmod.pack(
                args.path or ".",
                query,
                token_budget=args.token_budget,
                file_limit=args.file_limit,
                window=max(1, args.context),
                use_symbols=bool(getattr(args, "symbols", False)),
                diagnose=bool(getattr(args, "diagnose", False)),
                expected_file=getattr(args, "expected_file", None),
                expected_line=int(getattr(args, "expected_line", 0) or 0) or None,
            )
        else:
            result = shortcuts.route_context(args.path or ".", args.token_budget,
                                             args.file_limit)
    elif args.route_verb == "batch-peek":
        paths = args.paths or ([args.path] if args.path else [])
        result = shortcuts.route_batch_peek(paths, args.token_budget,
                                            args.lines_per_file)
    else:
        result = shortcuts.route_errors(args.path or "", args.max_lines,
                                        args.token_budget)
    return _out(args, result)


def cmd_phone(args):
    from ..core.route import phone as phonemod
    verb = args.phone_verb
    if verb == "info":
        return _out(args, phonemod.phone_info())
    if verb == "procs":
        return _out(args, phonemod.phone_procs(args.top, args.by))
    if verb == "net":
        return _out(args, phonemod.phone_net())
    if verb == "clip-get":
        return _out(args, phonemod.phone_clip_get())
    if verb == "clip-set":
        return _out(args, phonemod.phone_clip_set(args.text))
    if verb == "notify":
        return _out(args, phonemod.phone_notify(args.title, args.text))
    if verb == "wakelock":
        return _out(args, phonemod.phone_wakelock(args.on))
    if verb == "adb":
        return _out(args, phonemod.phone_adb(args.text))
    return 1


def cmd_code(args):
    """`xtforge code` — structure extraction (real AST where we can parse)."""
    from ..core.code import parse as codeparse
    verb = args.code_verb
    path = getattr(args, "path_flag", None) or args.path or (args.value if verb not in ("refs", "graph", "callers", "trace") else None) or "."
    if verb == "profile":
        from ..core.code.domain import comprehend_project
        info = comprehend_project(path)
        return _out(args, info, json.dumps(info, indent=2), code=0 if info.get("ok") else 1)
    if verb == "scaffold":
        from ..core.code.domain import scaffold_domain
        kind = getattr(args, "kind", "game_roblox") or "game_roblox"
        info = scaffold_domain(kind, path, name=getattr(args, "name", None) or "app")
        return _out(args, info, json.dumps(info, indent=2), code=0 if info.get("ok") else 1)
    if verb == "ui-plan":
        from ..core.code.roblox_ui import plan_roblox_ui
        ui_name = args.value or getattr(args, "name", None) or "App"
        kind = getattr(args, "kind", "shop") or "shop"
        info = plan_roblox_ui(ui_name, kind=kind if kind != "game_roblox" else "shop")
        return _out(args, info, json.dumps(info, indent=2), code=0 if info.get("ok") else 1)
    if verb == "ui-emit":
        from ..core.code.roblox_ui import emit_roblox_ui_luau, plan_roblox_ui
        ui_name = args.value or getattr(args, "name", None) or "App"
        kind = getattr(args, "kind", "shop") or "shop"
        bp = plan_roblox_ui(ui_name, kind=kind if kind != "game_roblox" else "shop")
        emitted = emit_roblox_ui_luau(bp)
        out_p = getattr(args, "out", None)
        if out_p:
            Path(out_p).parent.mkdir(parents=True, exist_ok=True)
            Path(out_p).write_text(emitted["module_luau"], encoding="utf-8")
        info = {"ok": True, "name": ui_name, "out": out_p, **emitted}
        return _out(args, info, emitted["module_luau"])
    if verb == "ui-audit":
        from ..core.code.roblox_ui import audit_roblox_ui
        target = args.path or args.value or "."
        info = audit_roblox_ui(target)
        return _out(args, info, json.dumps(info, indent=2), code=0 if info.get("ok") else 1)
    if verb == "ui-emulate":
        from ..core.code.roblox_ui import emulate_ui_layout, plan_roblox_ui, render_ui_preview_svg
        ui_name = args.value or getattr(args, "name", None) or "App"
        kind = getattr(args, "kind", "shop") or "shop"
        bp = plan_roblox_ui(ui_name, kind=kind if kind != "game_roblox" else "shop")
        emu = emulate_ui_layout(bp, viewport="all")
        svg = render_ui_preview_svg(bp, emu, viewport_name="desktop")
        out_p = getattr(args, "out", None)
        if out_p:
            Path(out_p).parent.mkdir(parents=True, exist_ok=True)
            Path(out_p).write_text(svg, encoding="utf-8")
        info = {**emu, "preview_svg": out_p}
        return _out(args, info, json.dumps(info, indent=2), code=0 if info.get("ok") else 1)
    if verb == "ui-templates":
        from ..core.code.ui_designer import list_ui_templates
        info = list_ui_templates()
        return _out(args, info, json.dumps(info, indent=2))
    if verb == "ui-design":
        from ..core.code.ui_designer import design_multi_ui
        ui_name = args.value or getattr(args, "name", None) or "App"
        kind = getattr(args, "kind", "shop") or "shop"
        fw = getattr(args, "framework", "roblox") or "roblox"
        out_dir = getattr(args, "out", None) or "."
        tpl = kind if kind != "game_roblox" else "shop"
        info = design_multi_ui(ui_name, framework=fw, template=tpl, out_dir=out_dir)
        return _out(args, info, json.dumps(info, indent=2), code=0 if info.get("ok") else 1)
    if verb == "symbols":
        info = codeparse.symbols(path)
        human = "\n".join(
            f"{s['line']:>5} {s['kind']:<10} {s['name']:<32} {s['signature']}"
            for s in info["symbols"]) or "(no symbols found)"
        if info.get("error"):
            human += f"\nnote: {info['error']}"
        return _out(args, info, human)
    if verb == "outline":
        info = codeparse.outline(path)

        def render(nodes, depth=0):
            lines = []
            for node in nodes:
                lines.append(f"{'  ' * depth}{node['kind']:<10} {node['name']} "
                             f"(L{node['line']})")
                lines.extend(render(node.get("children", []), depth + 1))
            return lines

        return _out(args, info,
                    "\n".join(render(info.get("tree", []))) or "(empty)")
    if verb == "refs":
        name = args.name or args.value
        if not name:
            return _out(args, {"ok": False, "error": "code refs needs --name"},
                        "error: code refs needs --name", code=2)
        info = codeparse.refs(path, name, limit=args.limit)
        human = "\n".join(f"{r['path']}:{r['line']}"
                          f"{'  [def]' if r['definition'] else ''} {r['text']}"
                          for r in info["refs"]) or "(no references)"
        return _out(args, info, human)
    if verb == "syntax":
        from ..core.code import syntax as codesyntax
        target_path = args.path or args.value or "."
        info = codesyntax.check_syntax(target_path)
        if info.get("ok"):
            human = f"[ok] {info['path']} ({info.get('language')}) syntax clean"
        else:
            errors = info.get("errors", [])
            lines = [f"[error] {info['path']} ({info.get('language')}): {len(errors)} syntax error(s)"]
            for err in errors:
                lines.append(f"  L{err.get('line')}:{err.get('column')} - {err.get('message')}")
                if err.get("snippet"):
                    lines.append(f"    {err['snippet']}")
            human = "\n".join(lines)
        return _out(args, info, human, code=0 if info.get("ok") else 1)
    if verb == "index":
        from ..core.code import graph as cg
        target_path = args.path or args.value or "."
        db_ov = Path(args.graph_db) if getattr(args, "graph_db", None) else None
        info = cg.index_workspace(target_path, db_path=db_ov)
        human = f"indexed {info['files_seen']} files ({info['total_symbols']} symbols, {info['total_edges']} edges) in {info['ms']}ms"
        return _out(args, info, human)
    if verb in ("graph", "callers"):
        from ..core.code import graph as cg
        sym = getattr(args, "symbol", None) or args.name or args.value
        if not sym:
            return _out(args, {"ok": False, "error": "code graph requires <symbol> (e.g. xtforge code graph MyFunc . --depth 2)"},
                        "error: code graph requires <symbol> (e.g. xtforge code graph MyFunc . --depth 2)", code=2)
        db_ov = Path(args.graph_db) if getattr(args, "graph_db", None) else None
        root_target = getattr(args, "path_flag", None) or args.path or (args.value if (getattr(args, "symbol", None) or args.name) else None) or "."
        info = cg.query_graph(sym, root=root_target, depth=getattr(args, "depth", 2), db_path=db_ov)
        lines = [f"defs={len(info['definitions'])} prod_callers={len(info.get('production_callers', info['callers']))} callees={len(info['callees'])}"]
        for d in info["definitions"][:6]:
            lines.append(f"  def {d['file']}:{d['line']} {d['signature']}")
        for c in info.get("production_callers", info["callers"])[:8]:
            lines.append(f"  <- {c['caller']} ({c['file']}:{c['line']} [{c.get('how', 'call')}])")
        for c in info["callees"][:8]:
            lines.append(f"  -> {c['target']} ({c['file']}:{c['line']})")
        return _out(args, info, "\n".join(lines))
    if verb == "audit":
        from ..core.code import audit as codeaudit
        target_path = getattr(args, "path_flag", None) or args.path or args.value or "."
        info = codeaudit.audit_workspace(target_path, max_findings=int(getattr(args, "limit", 25) or 25))
        lines = [f"audited {info['production_files']} production file(s); findings={info['finding_count']}"]
        for f in info["findings"]:
            lines.append(f"  [{f['severity']}] {f['category']} {f['file']}:{f['line']} ({f['function']}): {f['signal']}")
        return _out(args, info, "\n".join(lines))
    if verb == "trace":
        from ..core.code import trace as codetrace
        sym = getattr(args, "symbol", None) or args.name or args.value
        if not sym:
            return _out(args, {"ok": False, "error": "code trace requires <symbol> (e.g. xtforge code trace dispatch_request .)"},
                        "error: code trace requires <symbol> (e.g. xtforge code trace dispatch_request .)", code=2)
        root_target = getattr(args, "path_flag", None) or args.path or (args.value if (getattr(args, "symbol", None) or args.name) else None) or "."
        info = codetrace.trace_symbol(sym, root_target)
        lines = [f"trace {sym} found={info['found']} hops={len(info['active_path'])} disputed={len(info['disputed_edges'])}"]
        for step in info["active_path"]:
            lines.append(f"  {step.get('kind')}: {step.get('symbol')} ({step.get('file')}:{step.get('line')})")
        return _out(args, info, "\n".join(lines))
    if verb == "lsp":
        from ..core.code import lsp as lspmod
        action = args.value or "def"
        target_path = args.path or "."
        info = lspmod.query_lsp(
            action=action,
            target=target_path,
            line=int(getattr(args, "line", 1) or 1),
            col=int(getattr(args, "col", 1) or 1),
            symbol=getattr(args, "symbol", "") or "",
        )
        return _out(args, info, f"lsp {action} ({info['server']}): {len(info['definitions'])} defs, {len(info['references'])} refs")
    return _out(args, {"ok": False, "error": f"unknown verb: {verb}"},
                f"error: unknown verb {verb}", code=2)


def cmd_compress(args):
    from ..core.compress import legend, passes
    if args.text is not None:
        text = args.text
    elif args.path:
        text = open(args.path).read()
    else:
        text = sys.stdin.read()
    if args.legend:
        return _out(args, legend.apply_legend(text))
    res = passes.compress(text, args.level)
    if args.stats:
        res["stats"] = passes.line_stats(text)
    return _out(args, res, res["text"])


def cmd_ascii(args):
    from ..core.ascii import render
    banner = render(args.style)
    return _out(args, {"style": args.style, "banner": banner}, banner)


def cmd_version(args):
    from ..version import app_name, version_str, codename, xt_home
    return _out(args, {"name": app_name(), "version": version_str(),
                       "codename": codename(), "xt_home": str(xt_home())},
                f"{app_name()} {version_str()} (XT_HOME={xt_home()})")


def cmd_doctor(args):
    from ..core import diagnostics
    checks = diagnostics.checks(required_bytes=int(getattr(args, "need_bytes", 0) or 0))
    return _out(args, checks, json.dumps(checks, indent=2, default=str))


def cmd_skills(args):
    from pathlib import Path
    from ..version import project_root

    verb = getattr(args, "skills_verb", "list") or "list"
    skills_dir = project_root() / "skills"
    catalog: list[dict[str, str]] = []
    if skills_dir.is_dir():
        for tier in ("simple", "complex", "advanced"):
            tdir = skills_dir / tier
            if not tdir.is_dir():
                continue
            for p in sorted(tdir.iterdir()):
                if (p / "SKILL.md").is_file():
                    catalog.append({"tier": tier, "name": p.name, "path": str(p)})
    if verb == "path":
        return _out(args, {"ok": True, "skills_dir": str(skills_dir), "count": len(catalog)}, str(skills_dir))
    if verb == "install":
        import shutil
        home = Path(os.environ.get("HOME", str(Path.home())))
        targets = [
            home / ".dsh" / "skills",
            home / ".agents" / "skills",
            home / ".claude" / "skills",
            home / ".config" / "opencode" / "skills",
        ]
        installed_dirs = []
        for dst in targets:
            dst.mkdir(parents=True, exist_ok=True)
            for item in catalog:
                shutil.copytree(item["path"], dst / item["name"], dirs_exist_ok=True)
            installed_dirs.append(str(dst))
        return _out(
            args,
            {"ok": True, "count": len(catalog), "targets": installed_dirs},
            f"Installed {len(catalog)} skills to {len(installed_dirs)} directories",
        )
    human_lines = [f"{len(catalog)} XT-Forge skills ({skills_dir}):"]
    for item in catalog:
        human_lines.append(f"  [{item['tier']:<8}] {item['name']}")
    return _out(args, {"ok": True, "skills_dir": str(skills_dir), "count": len(catalog), "skills": catalog}, "\n".join(human_lines))


def cmd_guard(args):
    from ..core.route import guard
    verb = getattr(args, "guard_verb", "mode")
    if verb == "mode":
        new_mode = getattr(args, "value", None)
        if new_mode:
            mode = guard.set_perm_mode(new_mode)
            return _out(args, {"ok": True, "mode": mode, "engine": "python"}, f"guard mode set to {mode}")
        cur = guard.perm_mode()
        return _out(args, {"ok": True, "mode": cur, "engine": "python"}, f"guard mode: {cur}")
    return _out(args, {"ok": False, "error": f"unknown verb: {verb}"}, f"error: unknown verb {verb}", code=2)
