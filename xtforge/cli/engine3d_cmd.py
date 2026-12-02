"""CLI handler for `xtforge 3d ...`."""
from __future__ import annotations

import json
import sys
from pathlib import Path

from ..core import engine3d


def cmd_3d(args) -> int:
    verb = args.three_d_verb
    as_json = bool(getattr(args, "json", False))

    def emit(payload: dict, human: str = "") -> int:
        if as_json:
            print(json.dumps(payload, indent=2))
        else:
            print(human or json.dumps(payload, indent=2))
        return 0 if payload.get("ok", True) else 1

    if verb == "status":
        res = engine3d.status()
        return emit(res, f"xt-forge-3d root={res['engine_root']} workflows={len(res['workflows'])}")
    if verb == "workflows":
        res = engine3d.status()
        return emit({"ok": True, "workflows": res["workflows"]}, "\n".join(res["workflows"]))
    if verb == "dims":
        action = getattr(args, "action", None) or "search"
        query = getattr(args, "value", None) or getattr(args, "query", None) or "usb_c"
        res = engine3d.run_dims(action, query, limit=getattr(args, "limit", 10) or 10)
        return emit(res)
    if verb == "build":
        out_dir = getattr(args, "out", None) or "/tmp/xt3d_build"
        res = engine3d.run_build(
            out_dir,
            preset=getattr(args, "preset", None) or getattr(args, "value", None),
            width_mm=float(getattr(args, "width_mm", 64.0) or 64.0),
            depth_mm=float(getattr(args, "depth_mm", 118.0) or 118.0),
            height_mm=float(getattr(args, "height_mm", 41.0) or 41.0),
        )
        return emit(res)
    if verb == "gate":
        mesh = getattr(args, "value", None)
        if not mesh:
            return emit({"ok": False, "error": "usage: xtforge 3d gate <mesh.glb|stl>"})
        res = engine3d.run_gate(
            mesh,
            scale_to_mm=float(getattr(args, "scale_to_mm", 1000.0) or 1000.0),
            require_watertight=bool(getattr(args, "watertight", False)),
            max_tris=getattr(args, "max_tris", None),
        )
        return emit(res)
    if verb == "similarity":
        manifest = getattr(args, "value", None)
        if not manifest:
            return emit({"ok": False, "error": "usage: xtforge 3d similarity <parts_manifest.json>"})
        res = engine3d.run_similarity(manifest, min_score=float(getattr(args, "min_score", 0.90) or 0.90))
        return emit(res)
    if verb == "render":
        mesh = getattr(args, "value", None)
        out_png = getattr(args, "out", None) or "/tmp/xt3d_render.png"
        if not mesh:
            return emit({"ok": False, "error": "usage: xtforge 3d render <mesh.glb|stl> --out <out.png> [--studio-pbr]"})
        res = engine3d.run_render(mesh, out_png, studio_pbr=bool(getattr(args, "studio_pbr", False)), size=int(getattr(args, "size", 1024) or 1024))
        return emit(res)
    if verb == "compose":
        beauty = getattr(args, "value", None)
        out_dir = getattr(args, "out", None) or "/tmp/xt3d_packshots"
        if not beauty:
            return emit({"ok": False, "error": "usage: xtforge 3d compose <beauty.png> --out <dir>"})
        res = engine3d.run_compose(beauty, out_dir, lut=getattr(args, "lut", "commercial") or "commercial")
        return emit(res)
    if verb == "mcp":
        return engine3d.serve_mcp_stdio()

    print(f"unknown 3d verb: {verb}", file=sys.stderr)
    return 2
