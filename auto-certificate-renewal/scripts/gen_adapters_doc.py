"""Regenerate docs/ADAPTERS.md from the adapter capability declarations (python scripts/gen_adapters_doc.py)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from app.adapters import REGISTRY  # noqa: E402

out = ["# Device adapters", "",
       "Generated from the code by `scripts/gen_adapters_doc.py`. Do not edit by hand. Evidence for each status is in "
       "[TESTING-STATUS.md](TESTING-STATUS.md); new placement vs rotate in place per binding is in [PLACEMENT.md](PLACEMENT.md).", "",
       "Every adapter follows the same contract: preflight → install → read-back → bind → commit → verify (TLS leaf "
       "SHA-256 on the bound service) → management check. On any failure it rebinds the previous certificate. "
       "ACR keeps the last 2 ACR-made objects for rollback and never deletes objects it did not create (names start with `acr-`).", ""]
for kind, cls in sorted(REGISTRY.items()):
    c = cls.cap
    out += [f"## {c.label} (`{kind}`)", "", f"- Status: **{c.status}**", f"- Bindings: {', '.join(f'`{b}`' for b in c.bindings)}"]
    if c.creds:
        out.append(f"- Credentials: {', '.join(c.creds)}")
    for l in c.limitations:
        out.append(f"- {l}")
    out.append("")
Path(__file__).resolve().parent.parent.joinpath("docs", "ADAPTERS.md").write_text("\n".join(out))
print("wrote docs/ADAPTERS.md", len(REGISTRY), "adapters")
