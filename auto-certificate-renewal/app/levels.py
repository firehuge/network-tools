"""Encryption-level profiles: key type + signature hash presets, with FIPS/CNSA flags and per-device support.

A level id is stored as the certificate's key_type, so existing certs (ec256, ec384, rsa3072, rsa4096, rsa2048) keep working.
Support data comes from lab tests (marked "lab") or vendor documentation (marked "docs"). Anything not covered is
"unknown": ACR will still try (unless the operator blocks unknowns) and report what the device says.
"""
from dataclasses import dataclass

YES, WARN, NO, UNKNOWN = "yes", "warn", "no", "unknown"


@dataclass(frozen=True)
class Level:
    id: str
    label: str
    family: str          # rsa | ec | mldsa
    size: int            # RSA bits, EC curve bits, ML-DSA parameter set (44/65/87)
    hash: str            # signature digest for CSRs and issued certs ("" = built into the algorithm, ML-DSA)
    security_bits: int   # NIST SP 800-57 strength (ML-DSA: NIST category 2/3/5 -> 128/192/256)
    fips_approved: bool  # approved for new signatures under FIPS 186-5 / FIPS 204
    fips_cc_classic: bool  # accepted by today's classical FIPS-CC device stacks (RSA/ECDSA with SHA-2)
    cnsa: str            # "", "1.0" or "2.0"
    pqc: bool
    policy: str          # default | approved | exception
    note: str = ""


LEVELS: dict[str, Level] = {lv.id: lv for lv in [
    Level("rsa2048", "RSA-2048 / SHA-256 (baseline)", "rsa", 2048, "sha256", 112, True, True, "", False, "exception",
          "112-bit; allowed through 2030 (SP 800-131A). Only for devices that cannot do better."),
    Level("rsa3072", "RSA-3072 / SHA-256", "rsa", 3072, "sha256", 128, True, True, "", False, "approved"),
    Level("rsa3072-sha384", "RSA-3072 / SHA-384 (CNSA 1.0)", "rsa", 3072, "sha384", 128, True, True, "1.0", False, "approved"),
    Level("rsa4096", "RSA-4096 / SHA-384", "rsa", 4096, "sha384", 140, True, True, "1.0", False, "approved"),
    Level("rsa4096-sha512", "RSA-4096 / SHA-512", "rsa", 4096, "sha512", 140, True, True, "1.0", False, "approved"),
    Level("ec256", "ECDSA P-256 / SHA-256", "ec", 256, "sha256", 128, True, True, "", False, "default"),
    Level("ec384", "ECDSA P-384 / SHA-384 (CNSA 1.0)", "ec", 384, "sha384", 192, True, True, "1.0", False, "approved"),
    Level("ec521", "ECDSA P-521 / SHA-512", "ec", 521, "sha512", 256, True, True, "", False, "approved",
          "Chrome, Edge and other BoringSSL clients do not accept P-521 server certificates; avoid it on browser-facing GUIs."),
    Level("mldsa44", "ML-DSA-44 (FIPS 204, PQC)", "mldsa", 44, "", 128, True, False, "", True, "approved"),
    Level("mldsa65", "ML-DSA-65 (FIPS 204, PQC)", "mldsa", 65, "", 192, True, False, "", True, "approved"),
    Level("mldsa87", "ML-DSA-87 (FIPS 204, PQC, CNSA 2.0)", "mldsa", 87, "", 256, True, False, "2.0", True, "approved"),
]}

# Not offered: composite/hybrid ML-DSA certificates (draft-ietf-lamps-pq-composite-sigs). No CA or device in the lab can
# create or validate them yet (OpenSSL 3.5 has no composite support), so ACR cannot issue or test them.


def get(level_id: str) -> Level:
    try:
        return LEVELS[level_id]
    except KeyError:
        raise ValueError(f"unknown level {level_id!r}; choose one of: {', '.join(LEVELS)}") from None


def _ver(v: str) -> tuple:
    out = []
    for p in (v or "0").replace("-", ".").split("."):
        n = "".join(ch for ch in p if ch.isdigit())
        out.append(int(n) if n else 0)
    return tuple(out[:3])


def support(kind: str, level_id: str, facts: dict | None = None, browser_facing: bool = False) -> tuple[str, str]:
    """(status, reason) for putting a certificate of this level on a device. facts: {"version", "fips_cc"} from preflight."""
    lv = get(level_id)
    f = facts or {}
    ver, fips = _ver(f.get("version", "")), bool(f.get("fips_cc"))
    warn_browser = lv.id == "ec521" and browser_facing
    if kind == "panos":
        if lv.pqc:
            if ver and ver < (12, 1):
                return NO, (f"PAN-OS {f.get('version') or 'before 12.1'} refuses ML-DSA certificates ('Unknown certificate algorithm'); "
                            "lab: 11.1.6, 11.2. Use ec384 or rsa4096 here and ML-KEM/PPK for the key exchange.")
            if fips:
                return NO, ("PAN-OS 12.1 FIPS-CC stores ML-DSA CA certificates but cannot validate an ML-DSA signature, so the "
                            "leaf import fails ('Certificate chain cannot be validated'); lab: 12.1.9 FIPS-CC.")
            return WARN, ("PAN-OS 12.1.2+ documents ML-DSA for testing only, not for SSL/TLS service profiles, GlobalProtect, "
                          "decryption or IKE (docs). Not lab-tested on a non-FIPS 12.1 device.")
        if warn_browser:
            return WARN, lv.note
        if lv.family == "ec" and lv.size == 521:
            return YES, ("lab: imported and served (11.1.6, 12.1.9 FIPS-CC); on-device key/CSR generation refuses P-521, "
                         "so ACR generates the key itself")
        return YES, "lab: imported, bound to the management SSL/TLS profile and served (11.1.6, 12.1.9 FIPS-CC)"
    if kind == "f5":
        if lv.pqc:
            return NO, "BIG-IP 17.5 stores an ML-DSA file as RSA key size 0 and cannot use it (lab: 17.5.1)."
        if lv.family == "ec" and lv.size == 521:
            return NO, ("BIG-IP refuses P-521 in an SSL profile: 'SSL profile ... has an unsupported named curve' "
                        "(lab: 17.5.1, rolled back automatically). Use ec384.")
        return YES, "lab: RSA and ECDSA P-256/P-384 import and bind (17.5.1)"
    if kind == "cisco-iosxe":
        if lv.pqc:
            return NO, ("ACR imports IOS XE certificates as PKCS#12, which cannot carry an ML-DSA key (lab 2026-12-06, "
                        "refused before any change); IOS XE ML-DSA support is not documented.")
        if lv.family == "ec":
            return NO, ("IOS XE refuses the ECDSA PKCS#12 import ('Enter the base 64 encoded pkcs12' then fails; lab: "
                        "C8000V 17.18.05, P-256/384/521). Use rsa3072 or rsa4096.")
        return YES, "lab: RSA 2048-4096 PKCS#12 import into a trustpoint (C8000V 17.18.05)"
    if kind == "vyos":
        if lv.pqc:
            return NO, ("VyOS refuses the ML-DSA private key ('Invalid private key on certificate', commit failed; "
                        "lab: 2026.11 rolling).")
        return YES, "lab: RSA 2048-4096 and ECDSA P-256/384/521 import (2026.11 rolling)"
    if kind in ("ftd", "pfsense", "mikrotik"):
        if lv.pqc:
            return NO, (f"{kind}: ACR cannot package an ML-DSA key for this device's import format (PKCS#12 / "
                        "traditional PEM), so it refuses before any change (lab 2026-12-06). Device support not documented.")
        lab = {"ftd": "FTDv 7.4.2 (FDM)", "pfsense": "pfSense 2.9.2", "mikrotik": "CHR RouterOS 7.24"}[kind]
        return YES, f"lab: RSA 2048-4096 and ECDSA P-256/384/521 import ({lab})"
    if kind in ("sshfiles", "simulated"):
        if lv.pqc:
            return WARN, "needs OpenSSL 3.5+ (or another ML-DSA stack) on the server and on every client that connects"
        return (WARN, lv.note) if warn_browser else (YES, "file-based targets take any key type")
    if fips and not lv.fips_cc_classic:
        return NO, (f"{kind} in FIPS / FIPS-CC mode: today's validated device crypto stacks accept only classical RSA/ECDSA "
                    "certificates with SHA-2, not ML-DSA. Use ec384 or rsa3072+.")
    if lv.pqc:
        return UNKNOWN, f"{kind}: ML-DSA support not documented or lab-tested; expect a refusal on import"
    if warn_browser:
        return WARN, lv.note
    if lv.family == "ec" and lv.size == 521:
        return UNKNOWN, f"{kind}: P-521 not lab-tested"
    return YES, "classical RSA/ECDSA"

def matrix(kinds_facts: dict[str, dict], levels: list[str] | None = None) -> list[dict]:
    """Rows of {level, <target>: (status, reason)} for a set of targets {name: {"kind", "version", "fips_cc"}}."""
    rows = []
    for lid in levels or list(LEVELS):
        row = {"level": lid, "label": LEVELS[lid].label}
        for name, tf in kinds_facts.items():
            row[name] = support(tf.get("kind", ""), lid, tf, tf.get("browser_facing", False))
        rows.append(row)
    return rows
