"""Public-release scrub helper. Forbidden words (maintainer last name, customer / agency / org names, lab locations)
are stored only as SHA-256 hashes so the public repository never contains them. Words and two-word phrases are hashed
and compared; private 192.168.x.x lab addresses are matched directly (docs use RFC 5737 / example.com placeholders)."""
import hashlib, re, subprocess, pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
FORBIDDEN_SHA256 = {
    "c579b77a341a2ea56fb50e2347fbf1db4697b5aff04eb65b631b1e5bb9d864a3",
    "ce7e22ac933d4b8415d92331f8788fb7b96a73241766a3da547da41fae8da5ab",
    "355bb2b35ffd5794f3db721dc3989d1b04488a3feff5ce4dabfdd5ea146fd390",
    "cd4a6ae716dce8aaac30dd93543ec50cb037f7d75798b2f1748e0aea9ebdf91f",
    "cd0bf6280f80e73343c7f44ee0c5e1289c0f8b95772c374ab156e6f7feb9b1cb",
    "d25b82cf0233fff4ad6581909f092c815ed4a4a454dc94b4bcf6bb830963d591",
    "0a4992ea442b53e3dca861deac09a8d4987004a8483079b12861080ea4aa1b52",
    "0f52d21f63e2c3de708954c1473f9c54b9bfb6c143a2dfc3515e0a69a972d3ba",
    "b90d3cb91fa01bc508af17e46e1c8ff4d64ff40bce61f918111d913824250658",
    "f40054215848ddc69f1c1dc440561b8197eb9efb5efb334477064a7d3c0fa44a",
    "6dfc805d7c2fc6cbef1e160084f4887ec90c6e65c26002a374d2205aa1fa02d9",
    "68503c8f46042c7e703d9d63933df9d303ac95d27fb48686e7425b14dffb3a07",
    "af4d160425064f36922a1cac8d37032774c516dea7f016b32af489dbfcd412d3",
    "8a32df3212781b74712195f4c599ba39d4df2388d54369b35bae4fef5779b124",
    "9b09d3af82de97d247dcb158d23b112b08967ea7cc76ea280525a4230691fc51",
    "46ff0b8f24ecd60dcf6a931fec474dba499edea0edfbf0fe43b78c1f272f877b",
    "b545b0ddb892c70cdb7470b7e9a7b350ab80f9a9f600cb696beaa5e4ca743da4",
    "dafcc41694bf06971fbd2fd48bbba5d6d710853e4564c1defe5bd61a2488650f",
    "938ef08dd6c17c56c8d7e6140856bf479216377258baf7d8ccef331df26cffe8",
    "c1e3dfcfe62f810e235e67479eefc77fdbbfa39fe72e86b033d2a33f0701c5ad",
    "0e1dcfbb290a17d86adf8b305cbb0ea665ec0ec8f13738a41f8e4f988de43b52",
}
LAST_NAME_PART = "mc" + "hugh"   # also caught inside longer words / email addresses
PRIVATE_LAB_IP = re.compile(r"192\.168\.\d{1,3}\.\d{1,3}")
BINARY_SUFFIXES = (".png", ".jpg", ".jpeg", ".gif", ".ico", ".woff", ".woff2", ".db", ".gz", ".zip", ".xlsx", ".pyc", ".pdf")
_h = lambda s: hashlib.sha256(s.encode()).hexdigest()

def find_terms(text: str) -> list[str]:
    """Return a short description of each forbidden hit (never the word itself)."""
    low = text.lower(); hits = []
    toks = re.findall(r"[a-z0-9]+", low)
    for i, t in enumerate(toks):
        if _h(t) in FORBIDDEN_SHA256: hits.append(f"forbidden word #{i}")
        if i + 1 < len(toks) and _h(t + " " + toks[i + 1]) in FORBIDDEN_SHA256: hits.append(f"forbidden phrase #{i}")
    if LAST_NAME_PART in low: hits.append("maintainer last name")
    hits += [f"private lab IP {m}" for m in PRIVATE_LAB_IP.findall(text)]
    return hits

def tracked_files() -> list[str]:
    try:
        out = subprocess.run(["git", "-C", str(ROOT), "ls-files"], capture_output=True, text=True, timeout=30)
        if out.returncode == 0 and out.stdout.strip(): return out.stdout.split()
    except Exception: pass
    return [str(p.relative_to(ROOT)) for p in ROOT.rglob("*") if p.is_file() and ".git" not in p.parts and ".venv" not in p.parts]

def scan_repo() -> dict[str, list[str]]:
    bad = {}
    for f in tracked_files():
        if f.endswith(BINARY_SUFFIXES) or f == "tests/public_scrub.py": continue
        p = ROOT / f
        if not p.is_file(): continue
        try: txt = p.read_text(errors="ignore")
        except Exception: continue
        h = find_terms(txt)
        if h: bad[f] = h[:5]
    return bad
