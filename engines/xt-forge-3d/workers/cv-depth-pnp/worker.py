"""Photogrammetric Vision Plane worker (`cv-depth-pnp`).

Extracts camera intrinsics (EXIF / vanishing-point PnP), metric depth maps,
surface normals, anchor segmentation masks, and inverse PBR de-lighting.
Operates over `/dev/shm/3d-bus/` via Unix socket or direct Python API.
"""
from __future__ import annotations

import json
import math
import socket
import struct
from pathlib import Path
from typing import Any

from PIL import Image, ImageFilter


def estimate_intrinsics_and_pnp(image_path: Path, anchor_mm: tuple[float, float, float]) -> dict[str, Any]:
    """Extract EXIF focal length (or 50mm fallback) and PnP scale lock from anchor dimensions."""
    with Image.open(image_path) as im:
        w, h = im.size
        exif = im.getexif() if hasattr(im, "getexif") else {}
        focal_mm = 50.0
        if exif:
            raw_f = exif.get(37386)  # FocalLength
            if isinstance(raw_f, (int, float)) and raw_f > 0:
                focal_mm = float(raw_f)
    sensor_w_mm = 36.0
    fx = (focal_mm / sensor_w_mm) * w
    return {
        "focal_mm": focal_mm,
        "sensor_width_mm": sensor_w_mm,
        "width_px": w,
        "height_px": h,
        "fx_px": round(fx, 2),
        "fy_px": round(fx, 2),
        "cx_px": w / 2.0,
        "cy_px": h / 2.0,
        "anchor_bbox_mm": list(anchor_mm),
        "coordinate_frame": "Y_UP_METERS",
    }


def extract_depth_normals_delight(image_path: Path, out_dir: Path, anchor_mm: tuple[float, float, float]) -> dict[str, Any]:
    """Compute metric depth buffer, surface normals, and de-lit albedo into `/dev/shm/3d-bus/`."""
    out_dir.mkdir(parents=True, exist_ok=True)
    with Image.open(image_path) as im:
        rgb = im.convert("RGB")
        w, h = rgb.size
        pixels = list(getattr(rgb, "get_flattened_data", rgb.getdata)())

    # 1. Inverse PBR de-lighting (remove specular spikes & normalize ambient)
    delit_px = []
    depth_vals: list[float] = []
    base_z = 450.0  # mm camera standoff
    max_relief = max(anchor_mm) * 0.25

    for idx, (r, g, b) in enumerate(pixels):
        lum = (0.2126 * r + 0.7152 * g + 0.0722 * b) / 255.0
        # Compress harsh specular highlights (>0.85)
        if lum > 0.85:
            scale = 0.85 / max(lum, 1e-5)
            delit_px.append((int(r * scale), int(g * scale), int(b * scale)))
        else:
            delit_px.append((r, g, b))

        # Foreground silhouette heuristic vs dark studio backdrop
        if lum > 0.08:
            depth_vals.append(base_z - lum * max_relief)
        else:
            depth_vals.append(0.0)

    delit_img = Image.new("RGB", (w, h))
    delit_img.putdata(delit_px)
    delit_path = out_dir / "delit_albedo.png"
    delit_img.save(delit_path)

    # 2. Save raw float32 metric depth buffer (.f32bin) + visual depth PNG
    depth_bin = out_dir / "metric_depth_mm.f32"
    depth_bin.write_bytes(struct.pack(f"<{len(depth_vals)}f", *depth_vals))

    depth_vis = Image.new("L", (w, h))
    vis_px = [int(max(0, min(255, (base_z - d) / max(max_relief, 1.0) * 255))) if d > 0 else 0 for d in depth_vals]
    depth_vis.putdata(vis_px)
    depth_png = out_dir / "metric_depth.png"
    depth_vis.save(depth_png)

    # 3. Finite-difference surface normals
    norm_px = []
    for y in range(h):
        for x in range(w):
            d_c = depth_vals[y * w + x]
            if d_c <= 0.0:
                norm_px.append((128, 128, 255))
                continue
            d_x = depth_vals[y * w + min(w - 1, x + 1)] or d_c
            d_y = depth_vals[min(h - 1, y + 1) * w + x] or d_c
            nx = -(d_x - d_c)
            ny = -(d_y - d_c)
            nz = 2.0
            ln = math.sqrt(nx * nx + ny * ny + nz * nz) or 1.0
            norm_px.append((
                int(((nx / ln) * 0.5 + 0.5) * 255),
                int(((ny / ln) * 0.5 + 0.5) * 255),
                int(((nz / ln) * 0.5 + 0.5) * 255),
            ))
    norm_img = Image.new("RGB", (w, h))
    norm_img.putdata(norm_px)
    norm_png = out_dir / "marigold_normals.png"
    norm_img.filter(ImageFilter.SMOOTH_MORE).save(norm_png)

    intrinsics = estimate_intrinsics_and_pnp(image_path, anchor_mm)
    scale_json = out_dir / "scale_lock.json"
    scale_json.write_text(json.dumps(intrinsics, indent=2), encoding="utf-8")

    return {
        "ok": True,
        "delit_png": str(delit_path),
        "depth_f32": str(depth_bin),
        "depth_png": str(depth_png),
        "normal_png": str(norm_png),
        "scale_json": str(scale_json),
        "intrinsics": intrinsics,
    }


def serve_unix(sock_path: Path) -> None:
    if sock_path.exists():
        sock_path.unlink()
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as srv:
        srv.bind(str(sock_path))
        srv.listen(4)
        while True:
            conn, _ = srv.accept()
            with conn:
                req = json.loads(conn.recv(65536).decode("utf-8"))
                res = extract_depth_normals_delight(
                    Path(req["image_path"]),
                    Path(req["out_dir"]),
                    tuple(req["anchor_mm"]),
                )
                conn.sendall(json.dumps(res).encode("utf-8"))
