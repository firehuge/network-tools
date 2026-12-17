"""B-64 Linux side: deterministic config-evidence extractor for Linux hosts (no AI, no network).

  from app.compliance import linuxcfg
  b = linuxcfg.from_path("backup.tar.gz")            # or from_dir(path) or from_live(runner)
  recs = linuxcfg.audit(b, profiles=("stig", "cis_l1"))
  print(linuxcfg.summarize(recs))

Each record carries the value found, the verdict (pass / fail / needs-review / not-applicable / error), the exact file and line citations, and the SHA-256 of the input.
Command line: python -m app.compliance.linuxcfg <backup.tar.gz | directory> [--profile stig,cis_l1] [--json out.json] [--text]"""
from .bundle import Bundle, Insufficient, from_tar, from_dir, from_path, from_live, live_command, parse_live_stream, sha
from .core import PACK, PARSER, PROFILES, PROFILE_LABEL, CONTROLS, RULE_BM, BM, evaluate, audit, summarize, excerpt, dumps, controls_for, benchmarks_of
from . import ctl_sys, ctl_sys2, ctl_pam, ctl_audit   # noqa: F401  (register the controls)

__all__ = ["Bundle", "Insufficient", "from_tar", "from_dir", "from_path", "from_live", "live_command", "parse_live_stream", "PACK", "PARSER", "PROFILES", "PROFILE_LABEL", "CONTROLS",
           "evaluate", "audit", "summarize", "excerpt", "dumps", "controls_for", "benchmarks_of"]
