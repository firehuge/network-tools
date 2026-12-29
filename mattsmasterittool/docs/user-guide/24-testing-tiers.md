# Appendix B. Testing tiers

The testing matrix in the repository labels how each integration and feature was tested. This guide uses the same tiers, so you can tell what was checked on real hardware and what was not.

## The tiers

| Tier | Meaning |
|---|---|
| Live device | Checked on real lab hardware or virtual machines. This is the testing matrix tier **Live-tested (real device / lab)**. |
| Public API | Checked against an official developer sandbox or a live public API. This is the testing matrix tier **Live-tested (public / dev API)**. |
| Sandbox or simulated | Checked by test suites or simulated environments, for example simulated AWS. This is the testing matrix tier **Simulated / automated tests**. |
| Not yet tested (logic only) | Built from standards and documents, and checked only as logic. This maps to the testing matrix tier **Inferred / not live-tested**. |

## Where to see the tier of a feature

Part IV shows the testing tier of each firewall and network check in the **Testing tier** column.
