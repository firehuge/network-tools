"""Click-to-update for the network-tools app tools (shared module; keep this file byte-identical in every tool).

Copies live in every app tool (PAAT src/panlab/toolupdate.py, Auto-Certificate-Renewal app/toolupdate.py, ...).
A fix here goes to all of them, together with the shared test file tests/test_toolupdate.py.

Rules (owner decision, 2026-12-06):
- Runs ONLY when a person clicks "Check for updates" or runs the CLI. No background or scheduled checks, no telemetry,
  nothing sent but the GET requests below (GitHub Releases API + the release's own files).
- Single-file HTML tools never use this; they stay fully offline.
- Air-gapped / offline: fail with a clear message and the tool's "Get the latest version" link. Offline installs use
  `--from DIR` (verified the same way, no network).
- Trust: SHA256SUMS must carry a valid Ed25519 signature (SHA256SUMS.sig) from a key compiled into the tool (or an
  admin-controlled pubkeys file); every downloaded file must match its SHA-256 in that signed list; signed MSIs must
  also pass Authenticode on Windows with a pinned signer certificate. Keys are never taken from a release.
- Pre-releases are opt-in (checkbox / --pre / <ENV>_UPDATE_PRERELEASE=true). A tool that is itself running a
  semver pre-release (e.g. 0.3.0-beta.9) already opted into that channel, so it sees pre-releases too.

Settings (environment, <ENV> = the tool's prefix, e.g. PAAT, ACR):
  <ENV>_UPDATE_REPO           owner/repo (default firehuge/network-tools)
  <ENV>_UPDATE_PROXY          https://proxy:3128 (otherwise HTTPS_PROXY / NO_PROXY are honoured)
  <ENV>_UPDATE_CAFILE         PEM file with an extra trusted root (TLS-inspecting proxy)
  <ENV>_UPDATE_PRERELEASE     true = include pre-releases by default
  <ENV>_UPDATE_TOKEN_FILE     optional file with a GitHub token (only for a private mirror; never needed for the public repo)
  <ENV>_UPDATE_API            API base (default https://api.github.com; for an internal mirror)
  <ENV>_UPDATE_PUBKEYS_FILE   extra trusted Ed25519 keys, one base64 key per line (sites that sign their own builds)
  <ENV>_UPDATE_CODESIGN_SHA256  extra trusted Authenticode signer cert SHA-256 fingerprints (comma separated)
  <ENV>_UPDATE_DISABLED       true = hide/refuse the button (air-gapped sites that want no outbound attempt at all)
"""
from __future__ import annotations

import base64
import hashlib
import html
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

SHARED_VERSION = "1.1.0"
DEFAULT_REPO = "firehuge/network-tools"
DEFAULT_API = "https://api.github.com"
MAX_ASSET_BYTES = 600 * 1024 * 1024
MAX_NOTES_CHARS = 20000


class UpdateError(Exception):
    """Refused or failed; the message is safe to show to a user."""


class OfflineError(UpdateError):
    """GitHub could not be reached (offline, air-gapped, proxy or DNS problem)."""


@dataclass
class ToolSpec:
    name: str                      # release.json "name"
    display: str                   # shown to people
    tag_prefix: str                # e.g. "paat-v"
    current: str                   # installed version
    env: str                       # settings prefix, e.g. "PAAT"
    latest_url: str                # the tool's "Get the latest version" folder link
    cli: str                       # command shown in messages, e.g. "paat update"
    assets: dict = field(default_factory=dict)        # kind -> regex for the asset name (exactly one must match)
    pinned_keys: dict = field(default_factory=dict)   # key id -> base64 raw Ed25519 public key
    revoked_keys: dict = field(default_factory=dict)
    codesign_sha256: tuple = ()    # pinned Authenticode signer certificate SHA-256 fingerprints (hex, any case/colons)
    steps: dict = field(default_factory=dict)         # kind -> list of instruction lines ({path}, {dir}, {version})
    repo: str = ""                 # explicit owner/repo (wins over <ENV>_UPDATE_REPO and the default)

    def setting(self, key: str, default: str = "") -> str:
        return os.environ.get(f"{self.env}_UPDATE_{key}", default)


# ---------- versions ----------
_SEMVER = re.compile(r"^(?:[A-Za-z][A-Za-z0-9]*-)?v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$")


def parse_version(v: str):
    m = _SEMVER.match((v or "").strip())
    if not m:
        raise UpdateError(f"not a semantic version: {v!r}")
    pre = m.group(4)
    pre_key = (1,) if pre is None else (0,) + tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in pre.split("."))
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)), pre_key)


def is_prerelease(v: str) -> bool:
    return parse_version(v)[3] != (1,)


def newer(a: str, b: str) -> bool:
    """True if version a is newer than version b (semver precedence)."""
    return parse_version(a) > parse_version(b)


# ---------- Ed25519 (cryptography if installed, else a small RFC 8032 verifier: verification only) ----------
_P = 2 ** 255 - 19
_Q = 2 ** 252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, _P - 2, _P) % _P
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)


def _pt_add(a, b):
    A = (a[1] - a[0]) * (b[1] - b[0]) % _P
    B = (a[1] + a[0]) * (b[1] + b[0]) % _P
    C = 2 * a[3] * b[3] * _D % _P
    D = 2 * a[2] * b[2] % _P
    E, F, G, H = B - A, D - C, D + C, B + A
    return (E * F % _P, G * H % _P, F * G % _P, E * H % _P)


def _pt_mul(s, pt):
    q = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            q = _pt_add(q, pt)
        pt = _pt_add(pt, pt)
        s >>= 1
    return q


def _pt_eq(a, b):
    return (a[0] * b[2] - b[0] * a[2]) % _P == 0 and (a[1] * b[2] - b[1] * a[2]) % _P == 0


def _recover_x(y, sign):
    if y >= _P:
        return None
    x2 = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P) % _P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = x * _SQRT_M1 % _P
    if (x * x - x2) % _P != 0:
        return None
    if (x & 1) != sign:
        x = _P - x
    return x


def _decompress(s: bytes):
    if len(s) != 32:
        return None
    y = int.from_bytes(s, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _recover_x(y, sign)
    return None if x is None else (x, y, 1, x * y % _P)


_GY = 4 * pow(5, _P - 2, _P) % _P
_GX = _recover_x(_GY, 0)
_G = (_GX, _GY, 1, _GX * _GY % _P)


def ed25519_verify_pure(pub: bytes, msg: bytes, sig: bytes) -> bool:
    if len(pub) != 32 or len(sig) != 64:
        return False
    a = _decompress(pub)
    r = _decompress(sig[:32])
    if a is None or r is None:
        return False
    s = int.from_bytes(sig[32:], "little")
    if s >= _Q:
        return False
    h = int.from_bytes(hashlib.sha512(sig[:32] + pub + msg).digest(), "little") % _Q
    return _pt_eq(_pt_mul(s, _G), _pt_add(r, _pt_mul(h, a)))


def ed25519_verify(pub: bytes, msg: bytes, sig: bytes) -> bool:
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError:
        return ed25519_verify_pure(pub, msg, sig)
    try:
        from cryptography.exceptions import UnsupportedAlgorithm
    except ImportError:  # pragma: no cover
        UnsupportedAlgorithm = ValueError
    try:
        Ed25519PublicKey.from_public_bytes(pub).verify(sig, msg)
        return True
    except (InvalidSignature, ValueError):
        return False
    except UnsupportedAlgorithm:
        # OpenSSL FIPS provider without EdDSA: the release key is Ed25519, so check with the pure-Python verifier
        # (outside the validated module; see docs/security/FIPS-AND-KEYS.md) rather than crash the update check.
        return ed25519_verify_pure(pub, msg, sig)


def trusted_keys(spec: ToolSpec) -> dict:
    keys = {k: base64.b64decode(v) for k, v in spec.pinned_keys.items()}
    f = spec.setting("PUBKEYS_FILE")
    if f:
        with open(f, encoding="utf-8") as fh:
            for i, line in enumerate(fh):
                line = line.split("#", 1)[0].strip()
                if line:
                    keys[f"file:{i + 1}"] = base64.b64decode(line)
    revoked = {base64.b64decode(v) for v in spec.revoked_keys.values()}
    return {k: v for k, v in keys.items() if v not in revoked}


def verify_sums(sums: bytes, sig: bytes, keys: dict) -> str:
    """Return the id of the pinned key that signed SHA256SUMS, or raise UpdateError."""
    try:
        sigs = [base64.b64decode(x, validate=True) for x in sig.decode("ascii").split() if x]
    except Exception as e:
        raise UpdateError("SHA256SUMS.sig is not base64") from e
    if not sigs:
        raise UpdateError("SHA256SUMS.sig is empty")
    for kid, pub in keys.items():
        for raw in sigs:
            if ed25519_verify(pub, sums, raw):
                return kid
    raise UpdateError("SHA256SUMS signature does not verify against any pinned release key: refusing to update")


def parse_sums(sums: bytes) -> dict:
    out = {}
    for line in sums.decode("utf-8", "replace").splitlines():
        m = re.match(r"^([0-9a-fA-F]{64})\s+\*?(\S+)$", line.strip())
        if m:
            out[os.path.basename(m.group(2))] = m.group(1).lower()
    if not out:
        raise UpdateError("SHA256SUMS lists no files")
    return out


def sha256_file(p) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def pick_asset(spec: ToolSpec, names, kind: str) -> str:
    rx = spec.assets.get(kind)
    if not rx:
        raise UpdateError(f"{spec.display} has no downloadable package for a {kind} install")
    hits = sorted(n for n in names if re.fullmatch(rx, n))
    if len(hits) != 1:
        raise UpdateError(f"release has {len(hits)} {kind} packages (need exactly 1)")
    return hits[0]


# ---------- HTTP (GET only) ----------
def _host_ok(url: str) -> bool:
    u = urllib.parse.urlsplit(url)
    return u.scheme == "https" or (u.scheme == "http" and u.hostname in ("127.0.0.1", "localhost", "::1"))


def _opener(spec: ToolSpec):
    proxy = spec.setting("PROXY")
    handlers = [urllib.request.ProxyHandler({"https": proxy, "http": proxy})] if proxy else []
    cafile = spec.setting("CAFILE")  # optional extra trust (a corporate TLS-inspection root, or a pinned bundle)
    ctx = ssl.create_default_context(cafile=cafile or None)
    return urllib.request.build_opener(*handlers, urllib.request.HTTPSHandler(context=ctx))


def _is_windows() -> bool:
    return sys.platform == "win32"


def _is_cert_error(e: BaseException) -> bool:
    r = getattr(e, "reason", e)
    return isinstance(r, ssl.SSLCertVerificationError) or isinstance(e, ssl.SSLCertVerificationError)


def _warm_windows_roots(url: str, proxy: str = "") -> None:
    """Windows loads a public root certificate into the machine store only the first time its own TLS stack meets it, so
    Python can fail on a fresh server that curl.exe or a browser would accept. One HEAD request through Windows' own
    stack (PowerShell) to the same host fixes that; the retry then verifies normally. Not a bypass: nothing is trusted
    that the Windows chain engine does not already trust."""
    host = urllib.parse.urlsplit(url).hostname or ""
    if not host or not re.fullmatch(r"[A-Za-z0-9.-]+", host):
        return
    cmd = f"Invoke-WebRequest -UseBasicParsing -Method Head -TimeoutSec 20 'https://{host}/' | Out-Null"
    if proxy and re.fullmatch(r"https?://[A-Za-z0-9._:@/-]+", proxy):
        cmd = cmd.replace("-TimeoutSec 20", f"-TimeoutSec 20 -Proxy '{proxy}'")
    try:
        subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", cmd], capture_output=True, timeout=45)
    except Exception:
        pass


def _token(spec: ToolSpec) -> str:
    f = spec.setting("TOKEN_FILE")
    if f:
        try:
            return Path(f).read_text(encoding="utf-8").strip()
        except OSError:
            return ""
    return ""


def make_http_get(spec: ToolSpec, timeout: float = 20):
    """Returns get(url, accept, sink=None) -> bytes (or streams into the open file `sink` and returns b'')."""
    op = _opener(spec)
    api_host = urllib.parse.urlsplit(spec.setting("API", DEFAULT_API)).hostname
    warmed: set = set()

    def get(url: str, accept: str = "application/octet-stream", sink=None) -> bytes:
        nonlocal op
        try:
            return _get_once(url, accept, sink)
        except OfflineError as e:
            host = urllib.parse.urlsplit(url).hostname
            if getattr(e, "cert_error", False) and _is_windows() and host not in warmed:
                warmed.add(host)
                if sink is not None:
                    sink.seek(0)
                    sink.truncate()
                _warm_windows_roots(url, spec.setting("PROXY"))
                op = _opener(spec)  # a new context re-reads the Windows certificate store
                return _get_once(url, accept, sink)
            raise

    def _get_once(url: str, accept: str, sink) -> bytes:
        if not _host_ok(url):
            raise UpdateError(f"refusing a non-HTTPS URL: {url}")
        req = urllib.request.Request(url, headers={"Accept": accept, "User-Agent": f"{spec.name}/{spec.current}",
                                                   "X-GitHub-Api-Version": "2022-11-28"})
        tok = _token(spec)
        if tok and urllib.parse.urlsplit(url).hostname == api_host:
            req.add_unredirected_header("Authorization", f"Bearer {tok}")  # never forwarded to a redirect target
        try:
            with op.open(req, timeout=timeout) as r:
                if sink is None:
                    data = r.read(MAX_ASSET_BYTES + 1)
                    if len(data) > MAX_ASSET_BYTES:
                        raise UpdateError("download is larger than the size limit")
                    return data
                n = 0
                for chunk in iter(lambda: r.read(1 << 20), b""):
                    n += len(chunk)
                    if n > MAX_ASSET_BYTES:
                        raise UpdateError("download is larger than the size limit")
                    sink.write(chunk)
                return b""
        except urllib.error.HTTPError as e:
            if e.code in (403, 429) and (e.headers.get("X-RateLimit-Remaining") == "0" or e.code == 429):
                raise UpdateError("GitHub's anonymous rate limit was reached; try again in an hour") from None
            if e.code == 404:
                raise UpdateError("not found on GitHub (wrong repository setting, or a private repository)") from None
            raise UpdateError(f"GitHub answered HTTP {e.code}") from None
        except (urllib.error.URLError, socket.timeout, TimeoutError, ConnectionError, ssl.SSLError, OSError) as e:
            reason = getattr(e, "reason", e)
            cert = _is_cert_error(e)
            hint = (f" The TLS certificate chain could not be verified: check the clock and any TLS-inspecting proxy; to trust an extra "
                    f"root set {spec.env}_UPDATE_CAFILE to its PEM file.") if cert else ""
            err = OfflineError(f"could not reach GitHub ({reason}).{hint}" if cert else f"could not reach GitHub ({reason})")
            err.cert_error = cert
            raise err from None
    return get


# ---------- releases ----------
def list_releases(spec: ToolSpec, http_get=None) -> list:
    http_get = http_get or make_http_get(spec)
    repo = spec.repo or spec.setting("REPO", DEFAULT_REPO)
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo):
        raise UpdateError(f"bad {spec.env}_UPDATE_REPO value {repo!r}")
    api = spec.setting("API", DEFAULT_API).rstrip("/")
    raw = http_get(f"{api}/repos/{repo}/releases?per_page=100", "application/vnd.github+json")
    try:
        data = json.loads(raw)
    except ValueError:
        raise UpdateError("GitHub returned something that is not JSON (a proxy login page?)") from None
    if not isinstance(data, list):
        raise UpdateError("unexpected answer from the GitHub releases API")
    out = []
    for r in data:
        tag = r.get("tag_name") or ""
        if r.get("draft") or not tag.startswith(spec.tag_prefix):
            continue
        ver = tag[len(spec.tag_prefix):]
        try:
            semver_pre = is_prerelease(ver)
        except UpdateError:
            continue
        out.append({
            "version": ver, "tag": tag, "title": r.get("name") or tag, "url": r.get("html_url") or "",
            "notes": (r.get("body") or "")[:MAX_NOTES_CHARS], "published": r.get("published_at") or "",
            "prerelease": bool(r.get("prerelease")) or semver_pre,
            "assets": {a["name"]: {"url": a.get("browser_download_url", ""), "api_url": a.get("url", ""),
                                   "size": a.get("size", 0)} for a in r.get("assets", []) if a.get("name")},
        })
    return sorted(out, key=lambda x: parse_version(x["version"]), reverse=True)


def include_pre(spec: ToolSpec, want=None) -> bool:
    if want is not None and want != "":
        return bool(want) if not isinstance(want, str) else want.lower() in ("1", "true", "yes", "on")
    if spec.setting("PRERELEASE", "false").lower() in ("1", "true", "yes", "on"):
        return True
    try:
        return is_prerelease(spec.current)
    except UpdateError:
        return False


def pick_latest(releases: list, pre: bool, pin: str | None = None):
    if pin:
        for r in releases:
            if parse_version(r["version"]) == parse_version(pin):
                return r
        raise UpdateError(f"release {pin} not found")
    return next((r for r in releases if pre or not r["prerelease"]), None)


def offline_message(spec: ToolSpec, why: str = "") -> str:
    return (f"Could not check for updates{': ' + why if why else ''}. This server may be offline or air-gapped, or "
            f"need a proxy ({spec.env}_UPDATE_PROXY). Get the latest version from {spec.latest_url} and install it "
            f"by hand, or copy the release files here and run `{spec.cli} --from <folder>` (verified the same way).")


def check(spec: ToolSpec, pre=None, http_get=None) -> dict:
    """One user-requested check. Never raises: returns a dict the GUI and CLI render."""
    base = {"tool": spec.display, "current": spec.current, "latest_url": spec.latest_url,
            "include_pre": include_pre(spec, pre), "shared_version": SHARED_VERSION}
    if spec.setting("DISABLED", "false").lower() in ("1", "true", "yes", "on"):
        return {**base, "status": "disabled",
                "message": f"Update checks are turned off on this server ({spec.env}_UPDATE_DISABLED). Get the latest version from {spec.latest_url}."}
    try:
        rels = list_releases(spec, http_get)
    except OfflineError as e:
        return {**base, "status": "offline", "message": offline_message(spec, str(e))}
    except UpdateError as e:
        return {**base, "status": "error", "message": offline_message(spec, str(e))}
    rel = pick_latest(rels, base["include_pre"])
    if rel is None:
        hidden = sum(1 for r in rels if r["prerelease"])
        msg = f"No {spec.display} release is published yet."
        if hidden and not base["include_pre"]:
            msg = f"No stable {spec.display} release yet ({hidden} pre-release(s) hidden: tick 'Include pre-releases')."
        return {**base, "status": "no-release", "message": msg}
    try:
        avail = newer(rel["version"], spec.current)
    except UpdateError:
        avail = True
    newer_list = [r for r in rels if (base["include_pre"] or not r["prerelease"]) and _safe_newer(r["version"], spec.current)]
    return {**base, "status": "update-available" if avail else "up-to-date", "latest": rel,
            "newer": [{"version": r["version"], "title": r["title"], "url": r["url"], "notes": r["notes"],
                       "prerelease": r["prerelease"]} for r in newer_list],
            "signed": "SHA256SUMS" in rel["assets"] and "SHA256SUMS.sig" in rel["assets"],
            "message": (f"{spec.display} {rel['version']} is available (installed {spec.current})." if avail
                        else f"{spec.display} {spec.current} is up to date (latest {rel['version']}).")}


def _safe_newer(a, b):
    try:
        return newer(a, b)
    except UpdateError:
        return False


# ---------- Authenticode (Windows MSI) ----------
def _fp(x: str) -> str:
    return re.sub(r"[^0-9a-f]", "", x.lower())


def authenticode_check(spec: ToolSpec, path, run=subprocess.run, is_windows=None) -> str:
    """On Windows: the MSI must be Authenticode-signed (hash intact) by a pinned certificate. Returns a status line."""
    is_windows = (os.name == "nt") if is_windows is None else is_windows
    if not is_windows:
        return "not checked here (not Windows); the signed SHA256SUMS covers this file"
    pinned = {_fp(x) for x in spec.codesign_sha256} | {_fp(x) for x in spec.setting("CODESIGN_SHA256").split(",") if x.strip()}
    lit = str(path).replace("'", "''")
    ps = ("$s=Get-AuthenticodeSignature -LiteralPath '" + lit + "'; $c=''; if ($s.SignerCertificate) "
          "{ $c=[Convert]::ToBase64String($s.SignerCertificate.RawData) }; "
          "[pscustomobject]@{Status=[string]$s.Status; Cert=$c} | ConvertTo-Json -Compress")
    try:
        r = run(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps], capture_output=True, text=True, timeout=120)
        info = json.loads((r.stdout or "").strip().splitlines()[-1])
    except Exception as e:
        raise UpdateError(f"could not run the Authenticode check: {e}") from None
    status = info.get("Status", "")
    # Valid = chain trusted; UnknownError/NotTrusted = signature and hash fine but the self-signed root is not in the store.
    if status not in ("Valid", "UnknownError", "NotTrusted"):
        raise UpdateError(f"Authenticode check failed ({status or 'no signature'}): refusing to install")
    cert = base64.b64decode(info.get("Cert") or "")
    fp = hashlib.sha256(cert).hexdigest() if cert else ""
    if not fp or fp not in pinned:
        raise UpdateError("MSI is signed by a certificate this tool does not trust (signer fingerprint not pinned): refusing")
    return f"Authenticode OK ({status}; signer SHA-256 {fp[:16]}...)"


# ---------- download + verify ----------
def _verify_files(spec: ToolSpec, d: Path, kind: str, keys=None, run=subprocess.run, is_windows=None) -> dict:
    for name in ("SHA256SUMS", "SHA256SUMS.sig"):
        if not (d / name).is_file():
            raise UpdateError(f"{name} is missing: unsigned releases are refused")
    sums_b = (d / "SHA256SUMS").read_bytes()
    kid = verify_sums(sums_b, (d / "SHA256SUMS.sig").read_bytes(), keys if keys is not None else trusted_keys(spec))
    sums = parse_sums(sums_b)
    art = pick_asset(spec, sums, kind)
    checked = [art] + (["release.json"] if "release.json" in sums else [])
    for name in checked:
        p = d / name
        if not p.is_file():
            raise UpdateError(f"{name} is missing from {d}")
        if sha256_file(p) != sums[name]:
            raise UpdateError(f"{name}: SHA-256 does not match the signed SHA256SUMS (corrupt or tampered): refusing")
    version = None
    if "release.json" in sums:
        meta = json.loads((d / "release.json").read_text(encoding="utf-8"))
        if meta.get("name") != spec.name:
            raise UpdateError(f"release.json is for {meta.get('name')!r}, not {spec.name}")
        version = meta.get("version")
    out = {"dir": str(d), "path": str(d / art), "asset": art, "sha256": sums[art], "key_id": kid, "version": version}
    out["authenticode"] = authenticode_check(spec, d / art, run, is_windows) if art.lower().endswith(".msi") else "n/a"
    return out


def verify_dir(spec: ToolSpec, d, kind: str, keys=None, run=subprocess.run, is_windows=None) -> dict:
    """Offline (`--from DIR`): the same checks as a download, no network."""
    return _verify_files(spec, Path(d), kind, keys, run, is_windows)


def download(spec: ToolSpec, rel: dict, kind: str, dest, http_get=None, keys=None, run=subprocess.run,
             is_windows=None) -> dict:
    """Download SHA256SUMS(.sig), check the signature, then the one package for this install kind; verify everything."""
    http_get = http_get or make_http_get(spec)
    d = Path(dest)
    d.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(d, 0o700)
    except OSError:
        pass
    for name in ("SHA256SUMS", "SHA256SUMS.sig"):
        if name not in rel["assets"]:
            raise UpdateError(f"release {rel['version']} has no {name}: unsigned releases are refused. "
                              f"Get it by hand from {spec.latest_url}.")
    use_api = bool(_token(spec))

    def url(name):
        a = rel["assets"][name]
        return a["api_url"] if use_api and a.get("api_url") else a["url"]

    for name in ("SHA256SUMS", "SHA256SUMS.sig"):
        (d / name).write_bytes(http_get(url(name)))
    sums_b = (d / "SHA256SUMS").read_bytes()
    verify_sums(sums_b, (d / "SHA256SUMS.sig").read_bytes(), keys if keys is not None else trusted_keys(spec))
    sums = parse_sums(sums_b)
    art = pick_asset(spec, sums, kind)
    wanted = [art] + (["release.json"] if "release.json" in sums else [])
    for name in wanted:
        if name not in rel["assets"]:
            raise UpdateError(f"{name} is listed in SHA256SUMS but not attached to the release")
        part = d / (name + ".part")
        with open(part, "wb") as fh:
            http_get(url(name), sink=fh)
        if sha256_file(part) != sums[name]:
            part.unlink(missing_ok=True)
            raise UpdateError(f"{name}: SHA-256 does not match the signed SHA256SUMS (corrupt or tampered): refusing")
        os.replace(part, d / name)
    out = _verify_files(spec, d, kind, keys, run, is_windows)
    if out["version"] and parse_version(out["version"]) != parse_version(rel["version"]):
        raise UpdateError(f"release.json says {out['version']} but the tag is {rel['version']}")
    out["version"] = rel["version"]
    out["steps"] = steps(spec, kind, out)
    return out


def steps(spec: ToolSpec, kind: str, verified: dict) -> list:
    path = verified.get("path", "")
    fmt = {"path": path, "dir": verified.get("dir", ""), "version": verified.get("version") or "", "asset": verified.get("asset", "")}
    return [line.format(**fmt) for line in spec.steps.get(kind, [])]


# ---------- HTML (escaped; tools wrap this in their own page) ----------
def render_html(result: dict) -> str:
    e = html.escape
    st = result.get("status", "")
    cls = {"update-available": "ok", "up-to-date": "ok", "downloaded": "ok"}.get(st, "warn")
    out = [f"<div class='upd-msg {cls}'><b>{e(result.get('message', ''))}</b></div>"]
    if st in ("offline", "error", "disabled", "no-release", "refused"):
        out.append(f"<p><a href='{e(result.get('latest_url', ''))}' rel='noopener noreferrer' target='_blank'>Get the latest version</a></p>")
    for r in result.get("newer", []) or []:
        tag = " (pre-release)" if r.get("prerelease") else ""
        out.append(f"<details open><summary>Release notes: {e(r['title'])}{e(tag)}</summary>"
                   f"<pre class='upd-notes' style='white-space:pre-wrap'>{e(r.get('notes') or '(no notes)')}</pre>"
                   f"<p><a href='{e(r['url'])}' rel='noopener noreferrer' target='_blank'>Open on GitHub</a></p></details>")
    v = result.get("verified")
    if v:
        out.append("<table class='upd-verified'>" + "".join(
            f"<tr><th>{e(k)}</th><td><code>{e(str(v.get(k, '')))}</code></td></tr>"
            for k in ("version", "asset", "path", "sha256", "key_id", "authenticode")) + "</table>")
        if v.get("steps"):
            out.append("<p>Next steps (run as an administrator):</p><ol>" + "".join(f"<li><code>{e(s)}</code></li>" for s in v["steps"]) + "</ol>")
    return "".join(out)


def cli_print(result: dict, out=print) -> None:
    out(result.get("message", ""))
    for r in result.get("newer", []) or []:
        out(f"\n== {r['title']}{' (pre-release)' if r.get('prerelease') else ''}\n{r.get('notes') or '(no notes)'}\n{r['url']}")
    if result.get("status") in ("offline", "error", "disabled"):
        out(f"Get the latest version: {result.get('latest_url', '')}")
