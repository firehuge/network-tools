# MMIT Accessibility Conformance Report (VPAT 2.5 Baseline — WCAG 2.1 Level A / AA)

**Product:** Matt's Master IT Tool (MMIT) Public Beta (`0.66.0-beta.1`)  
**Evaluation Method:** Automated `axe-core` (`wcag2a`, `wcag2aa`, `wcag21a`, `wcag21aa`) audit across 13 primary pages and interactive states (Login, Home light & dark, Compliance Hub, Devices, Tickets, Changes, Service Catalog, Reports, Device Sources, Settings/Admin, Command Palette, Activity Drawer) plus keyboard focus-trap verification (`tests/test_b35_wcag_aa.py`).

## Summary of `0.53.0-beta.1` Accessibility Improvements (B-35)

- **Automated `axe-core` result:** **0 rule hits / 0 node violations** across all 13 audited pages and states (down from 34 rule hits / 261 node violations prior to `0.53.0-beta.1`).
- **Landmarks & Document Structure:** `lang="en"` on root document, `<main tabindex="-1">` skip target, `scope="col"` table headers across shared and hub templates, and explicit `<label for>` associations.
- **Non-Text Content (Charts & SVGs):** `role="img"`, `<title>`, and `.sr-only` text alternatives on charts (`chart.js`, `asset.html`, `topology.html`, `dcim_pdus.html`, `sprs.html`).
- **Keyboard & Focus Management:** `window.mmitTrapFocus()` implementing Tab focus trapping, Escape dismissal, and focus restoration on Command Palette, Activity Drawer (`aria-modal="true"`), and Keyboard Shortcuts dialog, plus visible `:focus-visible` outlines.
- **Visual Contrast & Links:** WCAG 2.1 AA contrast compliance verified in both light and dark themes, with inline link underlines for non-color link distinction.

## WCAG 2.1 Conformance Table (Honest Self-Assessment)

| Criteria Group | Level | Conformance | Remarks & Verification |
|---|---|---|---|
| 1.1.1 Non-text Content | A | **Supports** | Charts and decorative/informational SVGs include `role="img"`, `<title>`, or `.sr-only` alternatives (B-35). |
| 1.3.1 Info and Relationships | A | **Supports** | Semantic landmarks (`<main>`), `<label for>`, and `scope="col"` headers verified via `axe-core` (0 violations). |
| 1.4.1 Use of Color | A | **Supports** | Inline link underlines and status text labels accompany color badges. |
| 1.4.3 Contrast (Minimum) | AA | **Supports** | Light and dark themes verified at 0 `color-contrast` violations in `axe-core`. |
| 2.1.1 Keyboard / 2.1.2 No Keyboard Trap | A | **Supports** | Modals and drawers use `mmitTrapFocus()` with Escape close and focus return; live keyboard trap checks pass. |
| 2.4.7 Focus Visible | AA | **Supports** | Global `:focus-visible` ring enforced across interactive controls. |
| 3.1.1 Language of Page | A | **Supports** | `<html lang="en">` present on all rendered templates. |
| 4.1.2 Name, Role, Value | A | **Supports** | `aria-modal="true"`, accessible names, and ARIA attributes verified at 0 `axe-core` violations. |
| Screen-Reader Manual Walkthrough (NVDA / JAWS / VoiceOver) | AA | **Partially Supports** | Automated `axe-core` and keyboard trap checks pass at 0 violations; full human screen-reader walkthrough across all 100+ routes is scheduled prior to 1.0 GA. |

## `0.53.0-beta.1` Accessibility Update (B-14 / B-35)
- Expanded WCAG 2.1 AA verification (`tests/test_b14_b35_a11y.py`) across newly added Enterprise (`E-03`–`E-05`, `E-10`), FIPS Crypto Inventory (`B-20`), Agency Checklists (`B-30`), and AI Evaluator (`B-23`) views, including `scope="col"` enforcement on all data tables.
- Added user preference to disable single-key keyboard shortcuts (WCAG 2.1.4 Character Key Shortcuts), auto-reload pause controls (WCAG 2.2.2 Pause, Stop, Hide), and verified dialog focus management + light/dark contrast across themes.
## `0.54.0-beta.1` – `0.66.0-beta.1` Accessibility Continuity
- All new UI views shipped in `0.54`–`0.63` (Integrations Hub, Portfolio Rollup, KEV Priority, IR Runbooks, EOL Radar, Vendor Risk, Access Reviews, DR Exercises, Risk Waivers, Security Training, SSP Workbench, Config Baselines, PIA Register, Network Auditors `N-01`–`N-13`, Opportunity Radar, and BYO MCP Hub) inherit the shared WCAG 2.1 AA base layout (`lang="en"`, skip link, `scope="col"` table headers, `:focus-visible`, light/dark contrast tokens, zero inline styles) and pass `test_nav_guard.py` G1–G4 (`0` orphans, `0` visible internal IDs).
