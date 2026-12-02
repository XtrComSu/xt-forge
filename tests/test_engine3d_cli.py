"""Tests for the embedded xt-forge-3d engine and `xtforge 3d` CLI."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "xtforge.cli", *args],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        timeout=120,
    )


class TestEngine3dCli(unittest.TestCase):
    def test_status_and_workflows(self) -> None:
        res = _run_cli("3d", "status", "--json")
        self.assertEqual(res.returncode, 0, res.stderr)
        data = json.loads(res.stdout)
        self.assertTrue(data.get("ok"))
        self.assertTrue(Path(data["engine_root"]).is_dir())
        self.assertIn("dag_a_photoreal", data.get("workflows", []))

        wf = _run_cli("3d", "workflows", "--json")
        self.assertEqual(wf.returncode, 0, wf.stderr)
        wf_data = json.loads(wf.stdout)
        self.assertTrue(wf_data.get("ok"))
        self.assertIn("dag_a_photoreal", wf_data.get("workflows", []))

    def test_su57_build_gate_similarity_and_render(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "su57"
            build = _run_cli("3d", "build", "--preset", "su57_felon", "--out", str(out_dir), "--json")
            self.assertEqual(build.returncode, 0, build.stderr + build.stdout)
            build_data = json.loads(build.stdout)
            self.assertTrue(build_data.get("ok"), build_data)

            glb_files = list(out_dir.glob("*.glb"))
            self.assertTrue(glb_files, f"no .glb produced in {out_dir}")
            glb = glb_files[0]

            gate = _run_cli("3d", "gate", str(glb), "--watertight", "--json")
            self.assertEqual(gate.returncode, 0, gate.stderr + gate.stdout)
            gate_data = json.loads(gate.stdout)
            self.assertTrue(gate_data.get("ok"), gate_data)

            manifest = out_dir / "parts_manifest.json"
            self.assertTrue(manifest.is_file(), f"missing {manifest}")
            sim = _run_cli("3d", "similarity", str(manifest), "--json")
            self.assertEqual(sim.returncode, 0, sim.stderr + sim.stdout)
            sim_data = json.loads(sim.stdout)
            self.assertTrue(sim_data.get("ok"), sim_data)

            png = Path(tmp) / "pbr.png"
            ren = _run_cli(
                "3d",
                "render",
                str(glb),
                "--out",
                str(png),
                "--studio-pbr",
                "--size",
                "256",
                "--json",
            )
            self.assertEqual(ren.returncode, 0, ren.stderr + ren.stdout)
            ren_data = json.loads(ren.stdout)
            self.assertTrue(ren_data.get("ok"), ren_data)
            self.assertTrue(png.is_file() and png.stat().st_size > 0)


if __name__ == "__main__":
    unittest.main()
