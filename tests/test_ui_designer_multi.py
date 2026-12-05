"""Tests for multi-framework UI emulator, templates, and designer (ImGui, Godot, Web, Roblox)."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from xtforge.core.code.ui_designer import design_multi_ui, list_ui_templates


class TestMultiFrameworkUI(unittest.TestCase):
    def test_templates_and_all_frameworks(self) -> None:
        tpls = list_ui_templates()
        self.assertTrue(tpls["ok"])
        for fw in ("roblox", "imgui", "godot", "web", "threejs"):
            self.assertIn(fw, tpls["frameworks"])
        for name in ("shop", "hud", "inventory", "debug_overlay", "settings", "dialog", "threejs_scene"):
            self.assertIn(name, tpls["templates"])

        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            # ImGui
            r_imgui = design_multi_ui("Inspector", framework="imgui", template="debug_overlay", out_dir=td_p / "imgui")
            self.assertTrue(r_imgui["ok"])
            self.assertIn("ImGui::SetNextWindowSizeConstraints", Path(r_imgui["files"]["imgui_hpp"]).read_text(encoding="utf-8"))

            # Godot
            r_godot = design_multi_ui("Bag", framework="godot", template="inventory", out_dir=td_p / "godot")
            self.assertTrue(r_godot["ok"])
            self.assertIn("GridContainer", Path(r_godot["files"]["godot_tscn"]).read_text(encoding="utf-8"))
            self.assertTrue(Path(r_godot["files"]["godot_gd"]).is_file())

            # Web
            r_web = design_multi_ui("Settings", framework="web", template="settings", out_dir=td_p / "web")
            self.assertTrue(r_web["ok"])
            self.assertIn("clamp(320px", Path(r_web["files"]["web_tsx"]).read_text(encoding="utf-8"))

            # Three.js
            r_3js = design_multi_ui("Studio", framework="threejs", template="threejs_scene", out_dir=td_p / "threejs")
            self.assertTrue(r_3js["ok"])
            t_src = Path(r_3js["files"]["threejs_ts"]).read_text(encoding="utf-8")
            self.assertIn("ACESFilmicToneMapping", t_src)
            self.assertIn("ResizeObserver", t_src)
            self.assertIn("renderer.dispose()", t_src)


if __name__ == "__main__":
    unittest.main()
