"""Tests for multi-language parsing (Luau, GDScript, Godot scenes, C#) and domain comprehension/scaffolding."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from xtforge.core.code.domain import comprehend_project, scaffold_domain
from xtforge.core.code.parse import symbols


class TestMultiLangDomain(unittest.TestCase):
    def test_luau_gdscript_tscn_csharp_parsing_and_scaffolds(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)

            # 1. Roblox Studio scaffold + comprehension
            rbx_dir = td_p / "roblox_game"
            s1 = scaffold_domain("game_roblox", rbx_dir, name="Obby")
            self.assertTrue(s1["ok"])
            (rbx_dir / "src/shared/Net.luau").write_text(
                "export type Packet = { id: number }\n"
                "local ev = Instance.new(\"RemoteEvent\")\n"
                "local function sendPacket(p: Packet)\nend\n",
                encoding="utf-8",
            )
            luau_syms = symbols(rbx_dir / "src/shared/Net.luau")
            self.assertEqual(luau_syms["language"], "luau")
            self.assertGreaterEqual(len(luau_syms["symbols"]), 2)

            rbx_prof = comprehend_project(rbx_dir)
            self.assertTrue(rbx_prof["ok"])
            self.assertEqual(rbx_prof["primary_domain"], "game_roblox")
            self.assertIn("Net.luau:RemoteEvent", rbx_prof["roblox_remotes"])

            # 2. Godot scaffold + .tscn scene + GDScript signals
            gd_dir = td_p / "godot_game"
            s2 = scaffold_domain("game_godot", gd_dir, name="Platformer")
            self.assertTrue(s2["ok"])
            (gd_dir / "main.tscn").write_text(
                '[gd_scene format=3]\n[node name="Player" type="CharacterBody2D"]\n',
                encoding="utf-8",
            )
            gd_prof = comprehend_project(gd_dir)
            self.assertTrue(gd_prof["ok"])
            self.assertEqual(gd_prof["primary_domain"], "game_godot")
            self.assertIn("main.gd:state_changed", gd_prof["godot_signals"])
            self.assertIn("main.tscn:Player", gd_prof["godot_nodes"])

            # 3. C# & UI frontend
            ui_dir = td_p / "ui_app"
            self.assertTrue(scaffold_domain("ui_frontend", ui_dir, name="HUD")["ok"])
            self.assertEqual(comprehend_project(ui_dir)["primary_domain"], "ui_frontend")

            cs_p = td_p / "Backend.cs"
            cs_p.write_text("public class MatchMaker {\n  public async Task<int> FindMatch() { return 1; }\n}\n", encoding="utf-8")
            cs_syms = symbols(cs_p)
            self.assertEqual(cs_syms["language"], "csharp")
            self.assertGreaterEqual(len(cs_syms["symbols"]), 1)


if __name__ == "__main__":
    unittest.main()
