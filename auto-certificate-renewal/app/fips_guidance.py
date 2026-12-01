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
