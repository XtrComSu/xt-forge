"""End-to-end verification tests for xt-forge-3d (3d-forge-mcp)."""
from __future__ import annotations

import importlib.util
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from PIL import Image, ImageDraw

ROOT = Path(__file__).resolve().parents[2]


def _load_mod(name: str, rel_path: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel_path)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


class TestXtForge3DE2E(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        # Ensure Rust workspace and Go mux binaries are built
        subprocess.run(["cargo", "build", "--workspace"], cwd=ROOT, check=True)
        subprocess.run(["go", "build", "-o", str(ROOT / "bin" / "go-dag-mux"), "."], cwd=ROOT / "apps" / "go-dag-mux", check=True)
        cls.target_dir = ROOT / "target" / "debug"
        cls.go_mux = ROOT / "bin" / "go-dag-mux"

    def test_e2e_photo_to_product_usbc_mouse(self) -> None:
        """(a) Photo-to-Product: cv-depth-pnp -> world-dims-db -> cad-precision -> rust-geo-gate -> rust-wire-raster -> photocraft."""
        cv = _load_mod("cv_worker", "workers/cv-depth-pnp/worker.py")
        cad = _load_mod("cad_worker", "forks/cad-precision/worker.py")
        blender = _load_mod("blender_worker", "forks/blender-headless/worker.py")

        with tempfile.TemporaryDirectory(prefix="xt3d_e2e_prod_") as td:
            run_dir = Path(td)
            ref_img = run_dir / "mouse_ref.png"
            im = Image.new("RGB", (128, 128), (12, 14, 18))
            ImageDraw.Draw(im).rounded_rectangle((32, 24, 96, 104), radius=16, fill=(180, 185, 195))
            im.save(ref_img)

            # 1. Lookup anchor in world-dims-db
            lookup = subprocess.check_output(
                [str(self.target_dir / "world-dims-db"), "--db", str(run_dir / "dims.db"), "lookup", "ergonomic_mouse_ref"],
                text=True,
            )
            anchor = json.loads(lookup)
            self.assertEqual(anchor["id"], "ergonomic_mouse_ref")
            w_mm, d_mm, h_mm = anchor["width_mm"], anchor["depth_mm"], anchor["height_mm"]

            # 2. CV vision plane
            vis = cv.extract_depth_normals_delight(ref_img, run_dir / "vision", (w_mm, d_mm, h_mm))
            self.assertTrue(vis["ok"])
            self.assertTrue(Path(vis["depth_f32"]).is_file())
            self.assertTrue(Path(vis["normal_png"]).is_file())

            # 3. CAD shell
            cad_res = cad.build_parametric_part(
                run_dir / "cad",
                width_mm=w_mm,
                depth_mm=d_mm,
                height_mm=h_mm,
                port_cutout="usb_c_receptacle",
            )
            self.assertTrue(cad_res["ok"])

            # 4. Rust geometry invariant gate (ΔAABB < 0.5mm, watertight)
            gate_out = subprocess.check_output(
                [
                    str(self.target_dir / "rust-geo-gate"),
                    "check",
                    cad_res["glb"],
                    "--scale-to-mm", "1000",
                    "--require-watertight",
                    "--max-delta-mm", "0.5",
                    "--target-w", str(w_mm),
                    "--target-d", str(h_mm),
                    "--target-h", str(d_mm),
                ],
                text=True,
            )
            verdict = json.loads(gate_out)
            self.assertTrue(verdict["ok"], verdict)
            self.assertTrue(verdict["mesh"]["watertight"])

            # 5. 5-pass wire-raster contact sheet
            sheet_png = run_dir / "contact_sheet.png"
            wire_out = subprocess.check_output(
                [str(self.target_dir / "rust-wire-raster"), cad_res["glb"], "--out", str(sheet_png)],
                text=True,
            )
            self.assertTrue(json.loads(wire_out)["ok"])
            self.assertTrue(sheet_png.is_file())

            # 6. Blender studio render -> PhotoCraft headless packshots
            studio = blender.render_studio_pass(Path(cad_res["glb"]), run_dir / "studio")
            pc_out = subprocess.check_output(
                [str(self.target_dir / "photocraft-headless"), studio["beauty_png"], "--out-dir", str(run_dir / "packshots")],
                text=True,
            )
            pc = json.loads(pc_out)
            self.assertTrue(pc["ok"], pc)
            self.assertEqual(len(pc["exports"]), 3)

    def test_e2e_photoreal_body_ansur_scale_and_web3d(self) -> None:
        """(b) Photorealistic Body (ANSUR scale lock) & (c) Web3D Asset (<= 15k tris, <= 4MB)."""
        gen3d = _load_mod("gen3d_worker", "forks/gen3d-unified/worker.py")
        blender = _load_mod("blender_worker", "forks/blender-headless/worker.py")

        with tempfile.TemporaryDirectory(prefix="xt3d_e2e_body_") as td:
            run_dir = Path(td)
            # ANSUR II 50th male stature = 1756mm (1.756m)
            g = gen3d.generate_asset(run_dir / "gen", prompt="athletic studio figure", provider="tripo", seed=42, bbox_m=(0.47, 1.756, 0.28))
            self.assertTrue(g["ok"])

            web = blender.decimate_and_export_web3d(Path(g["raw_glb"]), run_dir / "web", max_tris=15000)
            gate_out = subprocess.check_output(
                [
                    str(self.target_dir / "rust-geo-gate"),
                    "check",
                    web["glb"],
                    "--scale-to-mm", "1000",
                    "--max-tris", "15000",
                    "--max-glb-mb", "4.0",
                ],
                text=True,
            )
            verdict = json.loads(gate_out)
            self.assertTrue(verdict["ok"], verdict)
            self.assertAlmostEqual(verdict["mesh"]["size_mm"][1], 1756.0, delta=1.0)

    def test_e2e_custom_dag_hot_reload_and_tool_masking(self) -> None:
        """(d) Custom User DAG YAML hot-loaded into go-dag-mux over MCP stdio with stage tool masking."""
        custom_yaml = """
name: CUSTOM_ENCLOSURE_TEST
description: Custom hot-loaded enclosure workflow
coordinate_frame: Z_UP_MM
nodes:
  - id: step_cad
    worker: cad-precision
    allowed_tools: [cad_build, dims_lookup]
  - id: step_gate
    worker: rust-geo-gate
    allowed_tools: [geo_gate]
edges:
  - [step_cad, step_gate]
"""
        reqs = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "workflow_register", "arguments": {"yaml": custom_yaml}}},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "workflow_stage", "arguments": {"dag": "CUSTOM_ENCLOSURE_TEST", "stage": "step_gate"}}},
            {"jsonrpc": "2.0", "id": 4, "method": "tools/list"},
        ]
        proc = subprocess.run(
            [str(self.go_mux), "--workflows", str(ROOT / "config" / "workflows"), "--stdio"],
            input="\n".join(json.dumps(r) for r in reqs) + "\n",
            capture_output=True,
            text=True,
            check=True,
        )
        lines = [json.loads(l) for l in proc.stdout.strip().splitlines()]
        self.assertEqual(len(lines), 4)
        reg_text = lines[1]["result"]["content"][0]["text"]
        self.assertIn("CUSTOM_ENCLOSURE_TEST", reg_text)

        tools = [t["name"] for t in lines[3]["result"]["tools"]]
        self.assertIn("geo_gate", tools)
        self.assertNotIn("photocraft_compose", tools)
        self.assertNotIn("gen3d_generate", tools)


if __name__ == "__main__":
    unittest.main()
