"""Embedded XT-Forge-3D Engine bridge (`xtforge.core.engine3d`).

Resolves `engines/xt-forge-3d` (or sibling `../xt-forge-3d`) and dispatches
`world-dims-db`, `cad-precision`, `rust-geo-gate`, `rust-wire-raster`,
`photocraft-headless`, and `go-dag-mux`.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any


def engine_root() -> Path:
    repo_root = Path(__file__).resolve().parents[2]
    embedded = repo_root / "engines" / "xt-forge-3d"
    if embedded.is_dir():
        return embedded
    sibling = repo_root.parent / "xt-forge-3d"
    if sibling.is_dir():
        return sibling
    return embedded


def _bin_path(name: str) -> Path:
    root = engine_root()
    if name == "go-dag-mux":
        cand = root / "bin" / name
        if cand.is_file():
            return cand
    for prof in ("release", "debug"):
        cand = root / "target" / prof / name
        if cand.is_file():
            return cand
    # Also check sibling xt-forge-3d/target if running from embedded copy
    sib = root.parents[1].parent / "xt-forge-3d" if "engines" in root.parts else root
    for prof in ("release", "debug"):
        cand = sib / "target" / prof / name
        if cand.is_file():
            return cand
    if name == "go-dag-mux":
        cand = sib / "bin" / name
        if cand.is_file():
            return cand
    return root / "target" / "debug" / name


def status() -> dict[str, Any]:
    root = engine_root()
    bins = {
        n: {"path": str(_bin_path(n)), "built": _bin_path(n).is_file()}
        for n in ("world-dims-db", "rust-geo-gate", "rust-wire-raster", "photocraft-headless", "go-dag-mux")
    }
    wf_dir = root / "config" / "workflows"
    workflows = sorted(p.stem for p in wf_dir.glob("*.yaml")) if wf_dir.is_dir() else []
    return {
        "ok": root.is_dir(),
        "engine_root": str(root),
        "binaries": bins,
        "workflows": workflows,
    }


def _ensure_rust_bin(name: str) -> Path:
    p = _bin_path(name)
    if p.is_file():
        return p
    root = engine_root()
    subprocess.run(["cargo", "build", "--workspace"], cwd=str(root), check=True)
    return _bin_path(name)


def run_dims(action: str, query_or_id: str, *, db_path: str | None = None, limit: int = 10) -> dict[str, Any]:
    bin_p = _ensure_rust_bin("world-dims-db")
    db = db_path or str(Path(tempfile.gettempdir()) / "xt3d_world_dims.db")
    if action == "lookup":
        args = [str(bin_p), "--db", db, "lookup", query_or_id]
    elif action == "seed":
        args = [str(bin_p), "--db", db, "seed"]
    else:
        args = [str(bin_p), "--db", db, "search", query_or_id, "--limit", str(limit)]
    proc = subprocess.run(args, capture_output=True, text=True, check=True)
    return {"ok": True, "action": action, "result": json.loads(proc.stdout)}


def run_build(
    out_dir: str | Path,
    *,
    preset: str | None = None,
    width_mm: float = 64.0,
    depth_mm: float = 118.0,
    height_mm: float = 41.0,
) -> dict[str, Any]:
    worker = engine_root() / "forks" / "cad-precision" / "worker.py"
    args = [
        sys.executable, str(worker),
        "--out-dir", str(out_dir),
        "--width-mm", str(width_mm),
        "--depth-mm", str(depth_mm),
        "--height-mm", str(height_mm),
    ]
    if preset:
        args.extend(["--preset", preset])
    proc = subprocess.run(args, capture_output=True, text=True, check=True)
    return json.loads(proc.stdout)


def run_gate(
    mesh_path: str | Path,
    *,
    scale_to_mm: float = 1000.0,
    require_watertight: bool = False,
    max_tris: int | None = None,
) -> dict[str, Any]:
    bin_p = _ensure_rust_bin("rust-geo-gate")
    args = [str(bin_p), "check", str(mesh_path), "--scale-to-mm", str(scale_to_mm)]
    if require_watertight:
        args.append("--require-watertight")
    if max_tris is not None:
        args.extend(["--max-tris", str(max_tris)])
    proc = subprocess.run(args, capture_output=True, text=True)
    return json.loads(proc.stdout)


def run_similarity(manifest_path: str | Path, *, min_score: float = 0.90) -> dict[str, Any]:
    bin_p = _ensure_rust_bin("rust-geo-gate")
    proc = subprocess.run(
        [str(bin_p), "similarity", str(manifest_path), "--min-score", str(min_score)],
        capture_output=True,
        text=True,
    )
    return json.loads(proc.stdout)


def run_render(mesh_path: str | Path, out_png: str | Path, *, studio_pbr: bool = False, size: int = 1024) -> dict[str, Any]:
    bin_p = _ensure_rust_bin("rust-wire-raster")
    args = [str(bin_p), str(mesh_path), "--out", str(out_png)]
    if studio_pbr:
        args.extend(["--studio-pbr", "--size", str(size)])
    proc = subprocess.run(args, capture_output=True, text=True, check=True)
    return json.loads(proc.stdout)


def run_compose(beauty_png: str | Path, out_dir: str | Path, *, lut: str = "commercial") -> dict[str, Any]:
    bin_p = _ensure_rust_bin("photocraft-headless")
    proc = subprocess.run(
        [str(bin_p), str(beauty_png), "--out-dir", str(out_dir), "--lut", lut],
        capture_output=True,
        text=True,
        check=True,
    )
    return json.loads(proc.stdout)


def serve_mcp_stdio() -> int:
    root = engine_root()
    mux = _bin_path("go-dag-mux")
    if not mux.is_file():
        subprocess.run(["go", "build", "-o", str(root / "bin" / "go-dag-mux"), "."],
                       cwd=str(root / "apps" / "go-dag-mux"), check=True)
        mux = root / "bin" / "go-dag-mux"
    proc = subprocess.run(
        [str(mux), "--workflows", str(root / "config" / "workflows"), "--stdio"],
        cwd=str(root),
    )
    return proc.returncode
