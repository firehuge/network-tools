# MMIT Accessibility Conformance Baseline (WCAG 2.1 Level AA / Section 508)

**Product:** MMIT (Public Beta) | **Date:** 2026-12-18 | **Evaluation Method:** Automated `axe-core` e2e suite + manual keyboard/theme review across light and dark modes.

| Criterion | Level | Status | Notes |
|---|---|---|---|
| 1.1.1 Non-text Content | A | Partially Supports | Standard UI icons/images labeled; complex chart text alternatives tracked in B-35. |
| 1.3.1 Info and Relationships | A | Partially Supports | Semantic headings and landmarks in place; stacked responsive table `scope` pass tracked in B-35. |
| 1.4.3 Contrast (Minimum) | AA | Partially Supports | High-contrast dark and light themes verified by automated checks; secondary badge contrast pass tracked in B-35. |
| 2.1.1 Keyboard | A | Supports | Core navigation, forms, and dialogs operable via keyboard; single-key shortcut opt-out supported. |
| 2.4.1 Bypass Blocks | A | Supports | Consistent 7-item top navigation and page structure across views. |
| 3.1.1 Language of Page | A | Supports | `<html lang="en">` set in `base.html`. |
| 4.1.2 Name, Role, Value | A | Partially Supports | Native HTML form controls used throughout; modal focus-trap polish tracked in B-35. |

*Note: This is an honest pre-GA baseline (Beta). Full formal VPAT 2.5Rev508/WCAG publication follows completion of B-35.*
