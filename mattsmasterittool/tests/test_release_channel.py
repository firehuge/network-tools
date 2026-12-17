"""Release channel: private source says "Private build"; the public export sets "Public Beta"."""
import os, shutil, subprocess, sys, tempfile
from pathlib import Path
D = tempfile.mkdtemp(); os.environ.setdefault("ITOPS_DB", os.path.join(D, "t.db")); os.environ.setdefault("DATA_DIR", D)
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from app import meta

src = (ROOT / "app" / "meta.py").read_text()
line = [l for l in src.splitlines() if l.startswith("RELEASE_CHANNEL = ")]
assert len(line) == 1, line
assert meta.RELEASE_CHANNEL in ("Private build", "Public Beta"), meta.RELEASE_CHANNEL

tool = ROOT / "scripts" / "set_release_channel.py"
if tool.exists():   # private source (the helper is private-only and stripped from the public export)
    assert meta.RELEASE_CHANNEL == "Private build", "private source must default to Private build: " + meta.RELEASE_CHANNEL
    T = Path(tempfile.mkdtemp()) / "tree"; (T / "app").mkdir(parents=True)
    shutil.copy(ROOT / "app" / "meta.py", T / "app" / "meta.py")
    subprocess.run([sys.executable, str(tool), str(T), "Public Beta"], check=True, capture_output=True)
    out = (T / "app" / "meta.py").read_text()
    assert 'RELEASE_CHANNEL = "Public Beta"' in out.splitlines()
    a = [l for l in src.splitlines() if not l.startswith("RELEASE_CHANNEL")]
    b = [l for l in out.splitlines() if not l.startswith("RELEASE_CHANNEL")]
    assert a == b, "only the RELEASE_CHANNEL line may change"
    subprocess.run([sys.executable, str(tool), str(T), "Private build"], check=True, capture_output=True)
    assert 'RELEASE_CHANNEL = "Private build"' in (T / "app" / "meta.py").read_text().splitlines()
    assert subprocess.run([sys.executable, str(tool), str(T), "Stable"], capture_output=True).returncode == 2
else:               # public export
    assert meta.RELEASE_CHANNEL == "Public Beta", "public tree must carry Public Beta: " + meta.RELEASE_CHANNEL
# Optional: a staged public tree given in MMIT_PUBLIC_TREE must say "Public Beta".
pub = os.environ.get("MMIT_PUBLIC_TREE")
if pub:
    pl = [l for l in (Path(pub) / "app" / "meta.py").read_text().splitlines() if l.startswith("RELEASE_CHANNEL = ")]
    assert pl == ['RELEASE_CHANNEL = "Public Beta"'], (pub, pl)
print("ALL RELEASE CHANNEL PASS")
