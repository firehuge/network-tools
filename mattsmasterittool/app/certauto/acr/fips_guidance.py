"""What a device in FIPS-CC mode needs from the operator, shown on the device page and kept in step with docs/FIPS-NIST.md.
ACR detects the mode in preflight (PAN-OS: show system info operational-mode; FortiOS: system fips-cc status)."""

COMMON = [
    "Keys: RSA 2048+ (ACR default policy RSA 3072) or ECDSA P-256/P-384. Signatures SHA-256 or stronger on the leaf and every CA. ACR checks this before changing anything.",
    "The whole CA chain must be on the device before the leaf. ACR imports it root first. ACME (Let's Encrypt) chains end in a cross-signed certificate: give the self-signed root (ISRG Root X1 for production, (STAGING) Pretend Pear X1 for staging) with `acr set-device-settings <device> --pem-file extra_ca_pem=<root.pem>`.",
    "Turning FIPS-CC on (or off) resets the device (PAN-OS: factory reset; FortiOS: reboot, see the release's FIPS-CC guide). Re-create or re-check the ACR admin and API key afterwards, then run preflight.",
    "Do not restore a configuration backup taken before FIPS-CC was enabled: its admin password hashes are not valid in FIPS-CC mode and those accounts cannot log in. Re-create admins instead.",
]

VENDOR = {
    "panos": [
        "PAN-OS FIPS-CC refuses a PKCS#12 key import; ACR sends the leaf as PEM with a PKCS#8 key encrypted with PBES2 (PBKDF2-HMAC-SHA256, AES-256-CBC) and a one-time passphrase.",
        "Panorama must also be in FIPS-CC mode to manage a FIPS-CC firewall (and must run the same or a newer PAN-OS). A standalone FIPS-CC firewall can use ACR directly (mode firewall).",
        "After commit of FIPS-CC SSH settings, run `set ssh service-restart mgmt` once from the console or SSH changes stay pending; the XML API is not affected.",
        "Generate the API key with POST type=keygen (never put the password in a URL). A least-privilege XML API role (config, op, commit, import) is enough; see docs/VENDOR-API-SETUP.md.",
    ],
    "fortigate": [
        "FortiOS FIPS-CC refuses a leaf without the Basic Constraints extension. The default Microsoft AD CS policy module leaves it out; add CA:FALSE with a policy module such as TameMyCerts (docs/ADCS.md). Let's Encrypt leaves already carry it.",
        "Local certificate import works as PKCS#12 (PBES2/AES-256) once the CA chain is present.",
        "REST API admin: use a trusted-host list limited to the ACR server, and an admin profile with only the permissions in docs/REQUIREMENTS.md §4.11.",
    ],
}


def guidance(kind: str) -> list[str]:
    return VENDOR.get(kind, []) + COMMON if kind in VENDOR else COMMON


def is_fips(identity: dict | None, settings: dict | None) -> bool:
    s = (settings or {}).get("fips_cc")
    if isinstance(s, bool):
        return s
    return bool((identity or {}).get("fips_cc"))


# ---- crypto mode (FIPS-CC / FIPS / Normal) shown in the GUI ------------------------------------------------------------
MODES = {"fips-cc": "FIPS-CC", "fips": "FIPS", "normal": "Normal", "unknown": "Not checked"}


def crypto_mode(identity: dict | None, settings: dict | None) -> tuple[str, str]:
    """(mode, source). Manual override (settings.crypto_mode, or the older settings.fips_cc true/false) wins; otherwise what
    preflight read (PAN-OS show system info operational-mode, FortiOS system fips-cc). Adapters that cannot read the
    mode report Normal once the device has been read, "unknown" before that."""
    s, ident = settings or {}, identity or {}
    m = str(s.get("crypto_mode") or "").lower()
    if m in ("fips-cc", "fips", "normal"):
        return m, "manual"
    if isinstance(s.get("fips_cc"), bool):
        return ("fips-cc" if s["fips_cc"] else "normal"), "manual"
    om = str(ident.get("operational_mode") or "").lower()
    if om:
        return ("fips-cc" if om in ("fips-cc", "cc") else "fips" if om == "fips" else "normal"), "detected"
    if "fips_cc" in ident:
        return ("fips-cc" if ident["fips_cc"] else "normal"), "detected"
    if ident:
        return "normal", "assumed"
    return "unknown", "not read yet"


def is_fips_mode(mode: str) -> bool:
    return mode in ("fips-cc", "fips")


def import_formats(kind: str, mode: str) -> list[tuple[str, str, str]]:
    """(format, yes|no, reason) for how a key + certificate can be loaded onto this device in this mode."""
    fips = is_fips_mode(mode)
    rows = [("pkcs12", "yes", "PKCS#12 / .pfx with AES-256 (PBES2, PBKDF2-SHA256)"),
            ("pem-key", "yes", "PEM certificate + encrypted PKCS#8 key (PBES2 / AES-256)"),
            ("pkcs12-legacy", "yes" if not fips else "no",
             "3DES / SHA-1 PKCS#12 for old devices only" if not fips else "FIPS mode never accepts legacy 3DES / SHA-1 PKCS#12")]
    if kind == "panos" and fips:
        rows[0] = ("pkcs12", "no", "PAN-OS FIPS-CC refuses a PKCS#12 key import ('not an allowed keyword'); ACR sends PEM + encrypted PKCS#8 instead")
    if kind == "cisco-iosxe":
        rows[1] = ("pem-key", "no", "ACR imports IOS XE certificates as PKCS#12 into a trustpoint")
    return rows
