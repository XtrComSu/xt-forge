---
name: XTF-RobloxUI
description: Plan, emit, and evidence-audit responsive Roblox Studio Luau UIs (ScreenGui, UISizeConstraint, UIListLayout/UIGridLayout, WCAG contrast, TweenService) without layout overlap.
---

# XTF-RobloxUI (Advanced Tier)

**Quick start:** `/home/xtrcom/bin/xtforge code ui-plan Shop --kind shop --json` | `/home/xtrcom/bin/xtforge code ui-audit ShopUI.luau --json`

Build responsive, decoupled Roblox Studio UIs using constraint math, WCAG contrast verification, and evidence-based auditing instead of blind `UDim2` pixel guessing.

## When to use
- Designing or refactoring Roblox `ScreenGui` menus, HUDs, shops, inventories, or dialogs.
- Auditing existing `.luau` UI scripts for mobile/ultrawide scaling bugs, overlapping layouts, or small touch targets.

## Workflow
1. Generate a constraint-verified UI blueprint (`UISizeConstraint`, `AnchorPoint(0.5, 0.5)`, `UIListLayout`/`UIGridLayout`, WCAG contrast ratio):
   ```sh
   /home/xtrcom/bin/xtforge code ui-plan Shop --kind shop --json
   ```
2. Emit `--!strict` modular Luau (`ui-emit`) into your `ReplicatedStorage` / `StarterGui` module:
   ```sh
   /home/xtrcom/bin/xtforge code ui-emit Shop --kind shop --out src/shared/ShopUI.luau --json
   ```
3. Emulate resolved pixel bounding boxes across mobile/tablet/desktop/FHD and generate visual SVG previews + audited Luau in one shot:
   ```sh
   /home/xtrcom/bin/xtforge code ui-emulate Shop --kind shop --out Shop_preview.svg --json
   /home/xtrcom/bin/xtforge code ui-design Shop --kind shop --out ./ui_out --json
   ```
4. Audit any `.luau` UI file against responsiveness, `ResetOnSpawn`, layout-engine, and 36px touch-target rules:
   ```sh
   /home/xtrcom/bin/xtforge code ui-audit src/shared/ShopUI.luau --json
   ```

## Guardrails
- Always separate UI layout generation (`<Name>UI.luau`) from `RemoteEvent` / state controller scripts.
- Never ship a `ScreenGui` without `ResetOnSpawn = false`, `UISizeConstraint`/`UIAspectRatioConstraint`, and an automatic layout (`UIListLayout`/`UIGridLayout`).
