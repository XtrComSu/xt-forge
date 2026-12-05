"""Tests for evidence-based Roblox Studio UI planner, Luau emitter, and auditor."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from xtforge.core.code.roblox_ui import audit_roblox_ui, emit_roblox_ui_luau, plan_roblox_ui


class TestRobloxUI(unittest.TestCase):
    def test_plan_emit_and_audit_pass_vs_fail(self) -> None:
        bp = plan_roblox_ui("Shop", kind="shop", theme="dark_slate", items=["Sword", "Shield"])
        self.assertTrue(bp["ok"])
        self.assertTrue(bp["wcag_pass"])
        self.assertEqual(bp["responsive_rules"]["layout_engine"], "UIGridLayout")

        emitted = emit_roblox_ui_luau(bp)
        self.assertIn("ResetOnSpawn = false", emitted["module_luau"])
        self.assertIn("UISizeConstraint", emitted["module_luau"])

        with tempfile.TemporaryDirectory() as td:
            good_p = Path(td) / "ShopUI.luau"
            good_p.write_text(emitted["module_luau"], encoding="utf-8")
            good_audit = audit_roblox_ui(good_p)
            self.assertEqual(good_audit["verdict"], "PASS")
            self.assertTrue(good_audit["ok"])

            bad_p = Path(td) / "BadUI.luau"
            bad_p.write_text(
                'local g = Instance.new("ScreenGui")\n'
                'local b = Instance.new("TextButton")\n'
                'b.Size = UDim2.new(0, 120, 0, 20)\n',
                encoding="utf-8",
            )
            bad_audit = audit_roblox_ui(bad_p)
            self.assertEqual(bad_audit["verdict"], "NEEDS_FIXES")
            rules = {i["rule"] for i in bad_audit["issues"]}
            self.assertIn("reset_on_spawn", rules)
            self.assertIn("no_layout_engine", rules)
            self.assertIn("no_size_constraint", rules)
            self.assertIn("small_touch_target", rules)


if __name__ == "__main__":
    unittest.main()


from xtforge.core.code.roblox_ui import emulate_ui_layout, render_ui_preview_svg, run_ui_designer


class TestRobloxUIDesignerAndEmulator(unittest.TestCase):
    def test_emulate_and_full_designer_pipeline(self) -> None:
        bp = plan_roblox_ui("Inventory", kind="inventory", theme="neon_cyber", items=["Sword", "Bow", "Shield", "Potion"])
        emu = emulate_ui_layout(bp, viewport="all")
        self.assertTrue(emu["ok"])
        self.assertEqual(len(emu["viewports"]), 4)
        for vp in emu["viewports"]:
            self.assertEqual(vp["overlaps"], 0)
            self.assertFalse(vp["clipped_viewport"])

        svg = render_ui_preview_svg(bp, emu, viewport_name="desktop")
        self.assertIn("<svg", svg)
        self.assertIn("Inventory", svg)

        with tempfile.TemporaryDirectory() as td:
            res = run_ui_designer("Inventory", kind="inventory", theme="neon_cyber", out_dir=td)
            self.assertTrue(res["ok"])
            self.assertEqual(res["audit_verdict"], "PASS")
            for fpath in res["files"].values():
                self.assertTrue(Path(fpath).is_file())
