"""Every page shows the version, build date, and a plain link to the public copy."""
from __future__ import annotations

import pytest

from panlab import __build_date__, __version__
from panlab.web import auth, layers

LATEST = "https://github.com/firehuge/network-tools/tree/main/paat"


@pytest.fixture
def client(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    from panlab.web.app import app

    monkeypatch.setenv("PANLAB_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("PANLAB_USERS_FILE", str(tmp_path / "users.yaml"))
    monkeypatch.setenv("PANLAB_SESSION_KEY_FILE", str(tmp_path / "session.key"))
    monkeypatch.setenv("PANLAB_USER_AUDIT_FILE", str(tmp_path / "ua.jsonl"))
    viewer = next(lay for lay in layers.LAYERS if lay["id"] == "viewer")
    auth.add_user(
        "u-viewer",
        "viewer",
        "pw-synthetic-1234",
        tmp_path / "users.yaml",
        permissions=sorted(viewer["perms"]),
        customers=["*"],
    )
    return TestClient(app)


def _login(c):
    r = c.post("/login", data={"username": "u-viewer", "password": "pw-synthetic-1234"}, follow_redirects=False)
    assert r.status_code in (302, 303)


def _assert_stamp(text: str, where: str) -> None:
    assert "Get the latest version" in text, where
    assert LATEST in text, where
    assert f"v{__version__}" in text, where
    assert f"built {__build_date__}" in text, where
    assert f"href='{LATEST}'" in text or f'href="{LATEST}"' in text, where


def test_login_and_signed_in_pages_show_latest_link(client):
    login = client.get("/login")
    assert login.status_code == 200
    _assert_stamp(login.text, "/login")
    _login(client)
    for path in ("/home", "/help", "/help/about"):
        r = client.get(path)
        assert r.status_code == 200, path
        _assert_stamp(r.text, path)
        assert "Get the latest version" in r.text
