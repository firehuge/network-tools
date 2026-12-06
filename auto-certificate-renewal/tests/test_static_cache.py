"""Versioned /static URLs and Cache-Control so an upgrade cannot reuse a previous build's CSS/JS."""
from fastapi.testclient import TestClient

from app import version
from app.web import create_app


def _client(cfg):
    return TestClient(create_app(cfg, start_scheduler=False))


def test_pages_link_versioned_static_assets(cfg):
    token = version.asset_v()
    assert token.startswith(version.VERSION)
    html = _client(cfg).get("/login").text
    assert f'/static/acr.css?v={token}' in html
    assert f'/static/acr.js?v={token}' in html
    assert 'href="/static/acr.css"' not in html
    assert 'src="/static/acr.js"' not in html


def test_versioned_static_is_cached_for_a_year(cfg):
    r = _client(cfg).get(version.static_url("acr.css"))
    assert r.status_code == 200 and "text/css" in r.headers.get("content-type", "")
    cc = r.headers.get("cache-control", "").lower()
    assert "max-age=31536000" in cc and "immutable" in cc
    assert r.content  # real stylesheet, not an empty body


def test_unversioned_static_revalidates_with_etag(cfg):
    c = _client(cfg)
    r = c.get("/static/acr.css")
    assert r.status_code == 200
    cc = r.headers.get("cache-control", "").lower()
    assert "no-cache" in cc and "must-revalidate" in cc
    etag = r.headers.get("etag")
    assert etag
    r2 = c.get("/static/acr.css", headers={"if-none-match": etag})
    assert r2.status_code == 304
    # a stale ?v= after an upgrade/rollback must not be stored as a long-lived copy of the new file
    stale = c.get("/static/acr.css?v=0.0.0-old")
    assert stale.status_code == 200
    cc = stale.headers.get("cache-control", "").lower()
    assert "no-cache" in cc and "must-revalidate" in cc
    assert "immutable" not in cc
