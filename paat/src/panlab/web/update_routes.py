# SPDX-License-Identifier: Apache-2.0
"""Administration > Updates: the "Check for updates" button (user_admin only).

Nothing here runs unless an admin clicks: no background or scheduled check, no telemetry. Check = one GET to the GitHub
Releases API. Download = the release's SHA256SUMS, its Ed25519 signature and the one package for this install type,
all verified (see panlab.updates / panlab.toolupdate). Installing is an administrator command on the server.
"""
from __future__ import annotations

import html
from functools import partial

from fastapi import APIRouter, Form, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import HTMLResponse

from panlab import toolupdate as T, updates

router = APIRouter()
e = html.escape
BASE = "/admin/updates"


def _web():
    from panlab.web import app as webapp
    return webapp


def _body(result: dict | None, pre: bool) -> str:
    s = updates.spec()
    kind = updates.detect_kind()
    checked = " checked" if pre else ""
    out = [
        "<h2>Updates</h2>",
        f"<p>Installed: <b>PAAT {e(s.current)}</b> ({e(kind)} install). "
        f"<a href='{e(s.latest_url)}' rel='noopener noreferrer' target='_blank'>Get the latest version</a></p>",
        "<p class='muted'>PAAT never checks by itself. <b>Check for updates</b> asks GitHub Releases "
        "(firehuge/network-tools, <code>paat-v*</code> tags) once, now. Downloads are accepted only if the signed "
        "SHA256SUMS verifies against the release key built into PAAT and every file matches it (and, on Windows, the MSI's "
        "Authenticode signature is from the pinned PAAT release certificate). Offline or air-gapped? Use the link above, "
        "then <code>paat update --from &lt;folder&gt;</code>. Proxy: <code>PAAT_UPDATE_PROXY</code> or <code>HTTPS_PROXY</code>.</p>",
        f"<form method='post' action='{BASE}/check' class='card' style='display:inline-block;margin-right:8px'>"
        f"<label><input type='checkbox' name='pre' value='1'{checked}> Include pre-releases</label> "
        "<button class='btn' type='submit'>Check for updates</button></form>",
    ]
    if result is not None:
        out.append("<div class='card'>" + T.render_html(result) + "</div>")
        if result.get("status") == "update-available":
            if result.get("signed"):
                out.append(f"<form method='post' action='{BASE}/download' class='card'>"
                           f"<input type='hidden' name='pre' value='{'1' if pre else ''}'>"
                           "<button class='btn' type='submit'>Download and verify</button> "
                           "<span class='muted'>Saves it on this server; an administrator installs it.</span></form>")
            else:
                out.append("<p class='yellow'>This release has no signed SHA256SUMS, so PAAT will not download it. "
                           "Get it by hand from the link above and check it yourself.</p>")
    return "".join(out)


@router.get(BASE, response_class=HTMLResponse)
def updates_page(request: Request):
    w = _web()
    user = w.need(request, "user_admin")
    return w.page("Updates", _body(None, T.include_pre(updates.spec())), user)  # pre-ticked on a pre-release install


@router.post(BASE + "/check", response_class=HTMLResponse)
async def updates_check(request: Request, pre: str = Form("")):
    w = _web()
    user = w.need(request, "user_admin")
    r = await run_in_threadpool(partial(updates.check, pre=bool(pre)))
    return w.page("Updates", _body(r, bool(pre)), user)


@router.post(BASE + "/download", response_class=HTMLResponse)
async def updates_download(request: Request, pre: str = Form("")):
    w = _web()
    user = w.need(request, "user_admin")
    r = await run_in_threadpool(partial(updates.download_latest, pre=bool(pre)))
    return w.page("Updates", _body(r, bool(pre)), user)
