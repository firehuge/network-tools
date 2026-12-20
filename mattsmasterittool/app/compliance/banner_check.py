"""Profile-aware login banner normalization and matching for network STIG checks (N-01).

Pure helpers: no database writes, no network calls, no licensed STIG text bundled.
Federal/STIG profiles accept both Standard Mandatory DoD and DoW Notice and Consent
wording (from app.p4.banner.PRESETS) after whitespace normalization, or a custom
profile-specified reference string. Baseline/non-federal profiles stay presence-only.
"""
from __future__ import annotations
import html
import re
from typing import Iterable, Optional

FEDERAL_PROFILES = frozenset({
    "stig-legacy",
    "fedramp-moderate",
    "fips-strict",
    "fti-pub1075",
})


def _presets() -> dict[str, str]:
    from ..p4.banner import PRESETS
    return PRESETS


def normalize_banner(text: Optional[str]) -> str:
    """Normalize whitespace, escaped newlines, and XML entities for exact banner comparison."""
    s = html.unescape(text or "")
    s = s.replace("\\r\\n", " ").replace("\\n", " ").replace("\\r", " ").replace("\\t", " ")
    s = s.replace("\r\n", " ").replace("\n", " ").replace("\r", " ").replace("\t", " ")
    s = s.strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in ('"', "'"):
        s = s[1:-1].strip()
    return re.sub(r"\s+", " ", s).strip()


def approved_banners(profile_id: Optional[str] = None, banner_ref: str = "") -> list[str]:
    """Return list of approved banner texts for the given profile/ref, or [] for presence-only."""
    ref = (banner_ref or "").strip()
    presets = _presets()
    low = ref.lower()
    if low == "dod":
        return [presets["dod"]]
    if low == "dow":
        return [presets["dow"]]
    if low in ("dod_or_dow", "federal", "stig"):
        return [presets["dod"], presets["dow"]]
    if ref:
        return [ref]
    if (profile_id or "").strip().lower() in FEDERAL_PROFILES:
        return [presets["dod"], presets["dow"]]
    return []


def default_banner_for_profile(profile_id: Optional[str] = None, banner_ref: str = "", fallback: str = "") -> str:
    """Return the remediation banner text for a profile (approved[0] or fallback)."""
    app = approved_banners(profile_id, banner_ref)
    return app[0] if app else fallback


def banner_matches(device_text: Optional[str], approved: Iterable[str]) -> bool:
    """True when device_text is non-empty and matches any approved banner (or approved is empty)."""
    norm = normalize_banner(device_text)
    if not norm:
        return False
    app_list = [a for a in approved if normalize_banner(a)]
    if not app_list:
        return True
    low = norm.lower()
    return any(low == normalize_banner(a).lower() for a in app_list)


def extract_pan_banner(cfg: str) -> Optional[str]:
    """Extract inner text of PAN-OS <login-banner>...</login-banner>."""
    m = re.search(r"<login-banner>([\s\S]*?)</login-banner>", cfg or "", re.I)
    return m.group(1) if m else None


def extract_fgt_banner(cfg: str) -> Optional[str]:
    """Extract FortiOS pre_admin-disclaimer-text (or post_admin-disclaimer-text) replacemsg buffer."""
    text = cfg or ""
    for msg_name in ("pre_admin-disclaimer-text", "post_admin-disclaimer-text"):
        m = re.search(
            rf"config\s+system\s+replacemsg\s+admin\s+{re.escape(msg_name)}\b([\s\S]*?)\bend\b",
            text,
            re.I,
        )
        if not m:
            continue
        blk = m.group(1)
        bm = re.search(r'set\s+buffer\s+"((?:[^"\\]|\\.)*)"', blk, re.S)
        if bm:
            return bm.group(1)
        bm2 = re.search(r"set\s+buffer\s+(\S+)", blk)
        if bm2:
            return bm2.group(1)
    return None


def extract_junos_banner(active_paths: Iterable[str]) -> Optional[str]:
    """Extract configured Junos 'system login message' or 'system login announcement' text."""
    for path in active_paths:
        m = re.match(r'^system\s+login\s+(?:message|announcement)\s+(.*)$', path.strip())
        if m:
            return m.group(1).strip()
    return None
