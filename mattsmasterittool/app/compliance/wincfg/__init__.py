"""B-64 Windows side: deterministic config-evidence extractor for Windows 11, Windows 10, Windows Server 2022 and Windows Server 2019 (no AI, no network).

  from app.compliance import wincfg
  b = wincfg.from_path("host-bundle.zip")            # or from_dir(path), from_tar(path), from_live(runner)
  recs = wincfg.audit(b, profiles=("stig", "cis_l1"))
  print(wincfg.summarize(recs))

Each record carries the value found, the verdict (pass / fail / needs-review / not-applicable / error), the exact file and line citations, and the SHA-256 of the input.
Command line: python -m app.compliance.wincfg <bundle.zip | directory> [--profile stig,cis_l1] [--platform win2022] [--json out.json] [--text] [--param k=v]
The read-only collection script is app/compliance/wincfg/Collect-MmitWindowsEvidence.ps1 (also available as wincfg.collector_text())."""
from .bundle import Bundle, Insufficient, from_dir, from_zip, from_tar, from_path, from_live, live_script, collector_text, parse_live_stream, winrm_runner, psrp_runner, sha
from .core import (PACK, PARSER, PROFILES, STIG_PLATFORMS, PLATFORM_LABEL, CONTROLS, SOURCES, CAT, evaluate, audit, summarize, excerpt, dumps, controls_for, benchmarks_of,
                   detect_platform, platform_note, profile_label)
from . import ctl   # noqa: F401  (register the handlers)

__all__ = ["Bundle", "Insufficient", "from_dir", "from_zip", "from_tar", "from_path", "from_live", "live_script", "collector_text", "parse_live_stream", "winrm_runner", "psrp_runner",
           "PACK", "PARSER", "PROFILES", "STIG_PLATFORMS", "PLATFORM_LABEL", "CONTROLS", "SOURCES", "evaluate", "audit", "summarize", "excerpt", "dumps", "controls_for", "benchmarks_of",
           "detect_platform", "platform_note", "profile_label"]
