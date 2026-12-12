"""Official DISA STIG import with provenance.
Uses mini compilation fixture extracted from public Oct 2026 SRG/STIG Library.
Usage: BASE (optional — import path is DB-only; BASE unused but kept for run_all).
Never invents V-IDs; verifies rule counts against XCCDF in the fixture.
Cleans only frameworks whose source is the mini fixture name."""
import hashlib, io, json, os, re, sys, zipfile, xml.etree.ElementTree as ET, sqlite3
from pathlib import Path

FIX = Path(__file__).resolve().parent / "fixtures" / "stig"
MINI = FIX / "mini_library_oct2026.zip"
META = FIX / "mini_meta.json"
DB = os.environ.get("E2E_DB") or os.environ.get("ITOPS_DB") or "/tmp/p3/itops.db"
os.environ.setdefault("ITOPS_DB", DB)
sys.path.insert(0, ".")
from app import content

def ok(m): print("PASS", m)
def fail(m):
    print("FAIL", m); sys.exit(1)

def _strip_ns(root):
    for el in root.iter():
        if isinstance(el.tag, str) and "}" in el.tag:
            el.tag = el.tag.split("}", 1)[1]
    return root

def _xccdf_rule_count(data: bytes):
    root = _strip_ns(ET.fromstring(data))
    if root.tag == "data-stream-collection":
        root = next(root.iter("Benchmark"))
    title = (root.findtext("title") or "").strip()
    vids, n = [], 0
    for g in root.iter("Group"):
        for _r in g.findall("Rule"):
            n += 1; vids.append(g.get("id") or "")
    return title, n, vids

assert MINI.exists() and META.exists(), "missing STIG fixture"
meta = json.loads(META.read_text())
assert meta.get("parent_library_sha256", "").startswith("ea581eb2")
assert "October 2026" in meta.get("release_label", "")
ok(f"fixture present ({MINI.stat().st_size} bytes); parent sha {meta['parent_library_sha256'][:16]}…")

content.ensure_stig_carry_schema()
content.ensure_framework_provenance()

# Clean prior mini-import frameworks keyed by provenance sha (parent library sha stamped on fixture import)
db = sqlite3.connect(DB, timeout=10); db.row_factory = sqlite3.Row
PARENT_SHA = meta["parent_library_sha256"]
# Also track titles we are about to (re)import from the fixture so we can clean precisely
def _fixture_titles():
    titles=set()
    with zipfile.ZipFile(MINI) as z:
        for n in z.namelist():
            if not n.lower().endswith(".zip"): continue
            with zipfile.ZipFile(io.BytesIO(z.read(n))) as z2:
                for n2 in z2.namelist():
                    if n2.lower().endswith("xccdf.xml"):
                        title,_,_ = _xccdf_rule_count(z2.read(n2)); titles.add(title)
    return titles
TITLES = _fixture_titles()
fids = [r[0] for r in db.execute(
    "SELECT id FROM frameworks WHERE content_sha256=? OR name IN (%s)" % (",".join("?"*len(TITLES))),
    (PARENT_SHA, *TITLES))]
# Prefer only those matching fixture titles to avoid wiping a full-library import on same sha
fids = [r[0] for r in db.execute(
    "SELECT id FROM frameworks WHERE name IN (%s)" % (",".join("?"*len(TITLES))), tuple(TITLES))]
for fid in fids:
    db.execute("DELETE FROM fw_controls WHERE framework_id=?", (fid,))
    db.execute("DELETE FROM asset_frameworks WHERE framework_id=?", (fid,))
    db.execute("DELETE FROM frameworks WHERE id=?", (fid,))
db.commit()

data = MINI.read_bytes()
out, errs = content.import_stig_zip(
    data, MINI.name, only=None,
    source_url=meta["url"], content_sha256=meta["parent_library_sha256"],
    release_label=meta["release_label"],
)
if errs: fail(f"import errors: {errs}")
if len(out) < 2: fail(f"expected ≥2 benchmarks, got {out}")
ok(f"imported {len(out)} benchmarks from mini fixture")

file_counts = {}
with zipfile.ZipFile(io.BytesIO(data)) as z:
    for n in z.namelist():
        if not n.lower().endswith(".zip"): continue
        with zipfile.ZipFile(io.BytesIO(z.read(n))) as z2:
            for n2 in z2.namelist():
                if n2.lower().endswith("xccdf.xml"):
                    title, nr, vids = _xccdf_rule_count(z2.read(n2))
                    file_counts[title] = (nr, vids)

rows = db.execute(
    "SELECT id,name,n,source_url,content_sha256,release_label,source FROM frameworks WHERE name IN (%s)" % (",".join("?"*len(TITLES))),
    tuple(TITLES)).fetchall()
if not rows: fail("no frameworks for fixture titles")
for r in rows:
    if r["source_url"] != meta["url"]: fail(f"source_url {r['source_url']}")
    if r["content_sha256"] != meta["parent_library_sha256"]: fail("content_sha256 mismatch")
    if r["release_label"] != "October 2026": fail(f"release_label {r['release_label']}")
    if r["name"] not in file_counts: fail(f"unexpected title {r['name']}")
    if r["n"] != file_counts[r["name"]][0]:
        fail(f"count mismatch {r['name']}: db={r['n']} file={file_counts[r['name']][0]}")
ok(f"provenance + rule counts match XCCDF for {len(rows)} frameworks")

bad = db.execute(
    "SELECT vuln_id FROM fw_controls WHERE framework_id IN (%s) AND vuln_id NOT GLOB 'V-[0-9]*' LIMIT 5" % (",".join("?"*len(rows))),
    tuple(r["id"] for r in rows)).fetchall()
if bad: fail(f"non V-ID vuln_ids: {bad}")
all_vids = {v for _, vids in file_counts.values() for v in vids}
sample = db.execute(
    "SELECT vuln_id FROM fw_controls WHERE framework_id IN (%s) LIMIT 30" % (",".join("?"*len(rows))),
    tuple(r["id"] for r in rows)).fetchall()
for s in sample:
    if s["vuln_id"] not in all_vids: fail(f"invented? {s['vuln_id']}")
ok(f"all sample V-IDs present in fixture XCCDF ({len(sample)} checked)")

# download_stig_library meta shape (offline: pin "today" to Oct 2026 so first candidate matches our file)
import tempfile, shutil, datetime as dt
with tempfile.TemporaryDirectory() as td:
    libname = "U_SRG-STIG_Library_October_2026.zip"
    dest = Path(td) / libname
    shutil.copy(MINI, dest)
    old_dir = content.CONTENT_DIR
    content.CONTENT_DIR = td
    class FakeResp:
        status_code = 200
        headers = {"content-length": str(dest.stat().st_size)}
        def __init__(self, url=""): self._url = url
    import httpx
    real_head = httpx.head
    def fake_head(url, *a, **k):
        # Only the October 2026 URL "exists"
        if "October_2026" in url:
            return FakeResp(url)
        class Miss: status_code = 404; headers = {"content-length": "0"}
        return Miss()
    httpx.head = fake_head
    real_date = content.dt.date
    class FakeDate(dt.date):
        @classmethod
        def today(cls):
            return dt.date(2026, 10, 15)
    content.dt.date = FakeDate
    try:
        path, m = content.download_stig_library(progress=lambda _x: None)
        assert m["sha256"] and m["release_label"] == "October 2026", m
        assert "dl.dod.cyber.mil" in m["url"]
        assert os.path.basename(path) == libname
        ok(f"download_stig_library returns meta sha={m['sha256'][:16]}… release={m['release_label']}")
    finally:
        httpx.head = real_head
        content.dt.date = real_date
        content.CONTENT_DIR = old_dir

print("ALL PASS e2e_stig_official_import")
