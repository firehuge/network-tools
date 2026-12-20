# MMIT Optional AI Compliance Evaluator — NIST AI RMF 1.0 Note & Model Card (B-59)

**Applies to:** Matt's Master IT Tool (MMIT) Public Beta (`0.53.0-beta.1`+, `app/p4/aieval.py` & `app/p4/aiprov.py`)  
**Updated:** 2026-12-20 | **Status:** Optional feature — **OFF by default**

## 1. Intended Use & Hard Boundaries
- **Purpose:** Assist human compliance analysts by drafting candidate Class-B control evaluations from uploaded or collected evidence, citing verbatim quotes from the evidence text.
- **Not an Authority:** AI output is strictly advisory. Every verdict requires an authenticated human attestation in the MMIT web UI; the `/api/v1/ai/*` endpoints cannot auto-attest or sign off on controls.
- **Customer-Controlled Endpoint Only:** MMIT ships with no hosted AI service and no default external AI provider. Customers who opt in configure their own local (e.g., Ollama / vLLM) or internal OpenAI-compatible endpoint.
- **Kill Switch:** Platform administrators can disable AI evaluation globally at any time (`settings_ai.html` / kill switch), immediately halting all outbound inference calls.

## 2. NIST AI RMF 1.0 Alignment (Govern / Map / Measure / Manage)
| Function | MMIT Control Implemented | Verification |
|---|---|---|
| **GOVERN** | Off by default; admin-only provider configuration; explicit kill switch; RBAC separation between AI proposal and human attestation. | `tests/test_b23_ai_evaluator.py`, `e2e_rbac_matrix.py` |
| **MAP** | Scoped to Class-B manual/document evidence evaluation; licensed benchmark text (CIS/ISO/PCI) is never bundled by MMIT and never sent outside customer-chosen endpoints. | `SPEC-evidence-ai-stack.md` §2, `test_public_scrub.py` |
| **MEASURE** | Deterministic offline golden-set evaluation harness (`aieval.py`), verbatim-quote citation verifier (rejects fabricated/ungrounded quotes), and content-hash result caching. | `tests/test_b23_ai_evaluator.py`, `tests/test_aieval.py` |
| **MANAGE** | Mandatory pre-egress redaction preview & audit logging (IPs, secrets, emails, tokens stripped before inference), SSRF-guarded endpoint allowlist, and hash-chained `audit_log` custody trail linking proposer + human signer. | `app/p4/aieval.py`, `app/p4/aiprov.py`, `bandit -ll` |

## 3. Customer Deployment Model Card Template
When enabling B-23 in production, customers should record:
- **Model & Version:** *(e.g., local Llama 3.3 70B / Qwen 2.5 32B / internal Azure OpenAI deployment)*
- **Hosting Boundary:** *(On-prem air-gapped / GovCloud VPC / Private endpoint)*
- **Redaction Profile:** *(Default MMIT PII/secret scrubber + any org-specific regex rules)*
- **Golden-Set Pass Rate:** *(Recorded from MMIT's offline golden-set harness before go-live)*
- **Review Cadence & Owner:** *(ISSO / Compliance Lead)*
