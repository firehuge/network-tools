"""User guide screenshots: every marker maps to an image, and every image has a capture entry."""
import importlib.util
import re
import signal
import sys
from pathlib import Path
from urllib.parse import urlunsplit

import pytest

ROOT = Path(__file__).resolve().parent.parent
GUIDE = ROOT / "docs" / "user-guide"
SCRIPTS = ROOT / "scripts"


def load(name):
    if str(SCRIPTS) not in sys.path:
        sys.path.insert(0, str(SCRIPTS))
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / (name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(scope="module")
def builder():
    return load("build_user_guide")


@pytest.fixture(scope="module")
def capture():
    return load("capture_user_guide_screens")


def test_every_screenshot_marker_has_a_mapping(builder):
    brackets, prose, unmapped = [], [], []
    for ch in builder.load_chapters():
        for kind, value in ch["blocks"]:
            if kind != "p" or not isinstance(value, str):
                continue
            s = " ".join(value.split())
            m = builder.SHOT_MARK.match(s)
            if m:
                key = m.group(1).strip().lower()
                brackets.append(key)
                if key not in builder.SCREENSHOT_FILES:
                    unmapped.append((ch["file"], s))
            elif re.match(r"^screenshot\b", s, re.I) and not s.lower().startswith("screenshots in this guide"):
                hit = [p for p in builder.PROSE_SCREENSHOTS if s.lower().startswith(p)]
                prose.extend(hit)
                if not hit:
                    unmapped.append((ch["file"], s))
            if builder.screenshot_for_paragraph(s) is None and "[screenshot:" in s.lower():
                unmapped.append((ch["file"], s))
    assert not unmapped, unmapped
    assert len(brackets) + len(prose) > 0
    # No mapping should be left over from a removed marker.
    assert set(brackets) == set(builder.SCREENSHOT_FILES)
    assert set(prose) == set(builder.PROSE_SCREENSHOTS)


def test_every_screenshot_mapping_has_a_capture_entry(builder, capture):
    names = [s.name for s in capture.CAPTURES]
    assert len(names) == len(set(names)), "duplicate capture entries"
    mapped = set(builder.SCREENSHOT_FILES.values()) | {n for n, _c in builder.PROSE_SCREENSHOTS.values()}
    assert mapped - set(names) == set()
    assert set(names) - mapped == set()


def test_no_pending_screenshot_placeholders_remain():
    bad = []
    for f in sorted(GUIDE.glob("*.md")):
        if f.name == "25-faq.md":
            continue
        text = f.read_text(encoding="utf-8")
        for para in re.split(r"\n\s*\n", text):
            s = " ".join(para.split())
            if not re.search(r"screenshot|screen shot|screen capture|image", s, re.I):
                continue
            if re.search(r"to be added|later beta|screenshot not captured|screenshot coming", s, re.I):
                bad.append((f.name, s))
        for line in text.splitlines():
            if re.search(r"\[screenshot", line, re.I) and not re.fullmatch(r"\[Screenshot:\s*.+\]\s*", line.strip(), re.I):
                bad.append((f.name, line))
    assert not bad, bad


def test_capture_routes_do_not_hardcode_record_ids(capture):
    for s in capture.CAPTURES:
        if s.special != "installer":
            assert s.path.startswith("/"), s
        assert not re.search(r"/\d+(?:/|$|\?)", s.path + s.suffix), s
        assert not capture.blocked_path(s.path.split("?")[0]), s


def test_public_capture_is_read_only(capture):
    base = urlunsplit(("https", "demo.example.invalid", "/", "", ""))
    assert capture.request_allowed("GET", base + "assets", base)
    for method in ("POST", "PUT", "PATCH", "DELETE"):
        assert not capture.request_allowed(method, base + "assets", base)
    assert not capture.request_allowed("GET", base + "demo/stats", base)
    assert not capture.request_allowed("GET", base + "logout", base)
    other = urlunsplit(("https", "other.example.invalid", "/", "", ""))
    assert not capture.request_allowed("GET", other, base)


def test_privacy_check_rejects_private_content(capture):
    base = urlunsplit(("https", "demo.example.invalid", "/", "", ""))
    assert capture.page_problem("DEMO server firewall rules", base) is None
    assert capture.page_problem("visit demo.example.invalid", base)
    assert capture.page_problem("Mc" + "Hugh", base)
    assert capture.page_problem(".".join(["192", "168", "1", "10"]), base)
    assert capture.page_problem("-----BEGIN " + "PRIVATE KEY-----", base)
    assert capture.page_problem("AKIA" + "A" * 16, base)


def test_local_instance_stops_and_deletes_files_after_an_error(monkeypatch):
    local = load("user_guide_local")
    loc = local.LocalInstance()
    calls = []

    def fake_start():
        loc.start_dir = str(loc.dir)

    monkeypatch.setattr(loc, "start", fake_start)
    monkeypatch.setattr(loc, "stop", lambda: calls.append("stop"))
    with pytest.raises(RuntimeError):
        with loc:
            path = loc.dir
            assert path.is_dir()
            assert loc.base.startswith(urlunsplit(("http", "127.0.0.1", "", "", "")))
            for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
                assert loc.env[k] == "0"
            assert Path(loc.env["ITOPS_DB"]).parent == path
            assert Path(loc.env["DATA_DIR"]) == path
            assert "MMIT_GUIDE_BASE_URL" not in loc.env
            raise RuntimeError("capture failed")
    assert calls == ["stop"]
    assert not path.exists()


def test_termination_signal_raises_to_allow_cleanup():
    local = load("user_guide_local")
    before = signal.getsignal(signal.SIGTERM)
    with pytest.raises(SystemExit):
        with local.termination_cleanup():
            handler = signal.getsignal(signal.SIGTERM)
            handler(signal.SIGTERM, None)
    assert signal.getsignal(signal.SIGTERM) == before


def test_release_build_captures_with_local_instance():
    src = (SCRIPTS / "build_beta_release.sh").read_text(encoding="utf-8")
    assert re.search(r"scripts/capture_user_guide_screens\.py --with-local", src)
    local = (SCRIPTS / "user_guide_local.py").read_text(encoding="utf-8")
    assert not re.search(r"https?://", local)
