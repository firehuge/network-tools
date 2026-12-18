"""Compliance auditor export: deterministic offline ZIP and Executive Summary PDF.

Single status rule: every count, score and status comes from app.compliance.cstatus via app.compliance.devicecomp
(Exception > undated approved exception Needs review > Fail > Needs review > Pass > N/A).
Secrets are masked with cfgredact; personal details (prepared by, exception/action-item owners) are gated by include_pii.
100% offline: reportlab PDF with bundled DejaVu Sans (Helvetica fallback), no external assets or CDNs.
"""
from __future__ import annotations
import csv, datetime as dt, hashlib, io, json, re, zipfile
from typing import Iterable, Optional
from xml.sax.saxutils import escape
from fastapi import HTTPException
from ..db import q
from . import cstatus, devicecomp

_FIXED_ZIP_TIME = (2026, 1, 1, 0, 0, 0)


def _slug(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9_-]+", "_", (s or "").strip()).strip("_")[:48] or "item"


def _redact(text: str) -> str:
    if not text:
        return ""
    from ..p4 import cfgredact
    return cfgredact.redact(str(text))


def _csv_bytes(rows: list[dict], cols: list[str]) -> bytes:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(cols)
    for r in rows:
        w.writerow(["" if r.get(c) is None else r.get(c) for c in cols])
    return buf.getvalue().encode("utf-8")


def _json_bytes(obj) -> bytes:
    return (json.dumps(obj, indent=2, sort_keys=True, default=str) + "\n").encode("utf-8")


def _score(counts: dict) -> Optional[int]:
    """Same score rule as Compliance Overview (issorollup.apply_cstatus): active dated Exceptions and N/A excluded."""
    p = counts.get("Pass", 0)
    f = counts.get("Fail", 0)
    rv = counts.get("Needs review", 0)
    denom = p + f + rv
    return round(100 * p / denom) if denom else None


def collect(
    *,
    org_id: Optional[int] = None,
    asset_id: Optional[int] = None,
    allowed_orgs: Optional[Iterable[int]] = None,
    include_pii: bool = False,
    requester: str = "",
    today: Optional[dt.date] = None,
) -> dict:
    """Gather the full tenancy-scoped compliance dataset using cstatus/devicecomp."""
    today = today or dt.date.today()
    allowed = set(int(x) for x in allowed_orgs) if allowed_orgs is not None else None

    if org_id is not None:
        org = q("SELECT id, name FROM orgs WHERE id=?", (int(org_id),), one=True)
        if not org:
            raise HTTPException(404, "Customer not found")
        if allowed is not None and int(org_id) not in allowed:
            raise HTTPException(404, "Customer not found")
        scope_org = {"id": org["id"], "name": org["name"]}
    else:
        scope_org = None

    assets = devicecomp.visible_assets(org=int(org_id) if org_id is not None else 0)
    if allowed is not None:
        assets = [a for a in assets if a.get("org_id") in allowed]

    scope_asset = None
    if asset_id is not None:
        match = [a for a in assets if int(a["id"]) == int(asset_id)]
        if not match:
            raise HTTPException(404, "Device not found")
        assets = match
        scope_asset = {"id": match[0]["id"], "name": match[0]["name"], "org_id": match[0].get("org_id")}
        if scope_org is None and match[0].get("org_id"):
            o = q("SELECT id, name FROM orgs WHERE id=?", (match[0]["org_id"],), one=True)
            if o:
                scope_org = {"id": o["id"], "name": o["name"]}

    assets.sort(key=lambda a: ((a.get("name") or "").lower(), int(a["id"])))
    aids = [int(a["id"]) for a in assets]
    names = {int(a["id"]): a.get("name") or f"device-{a['id']}" for a in assets}
    rowmap = devicecomp.rows_for_assets(aids, today=today)

    all_rows = [r for aid in aids for r in rowmap.get(aid, [])]
    counts = devicecomp.summary(all_rows)
    score = _score(counts)

    # Devices (alphabetical by device name)
    devs_raw = devicecomp.device_rollup(assets, rowmap)
    devs_raw.sort(key=lambda d: ((d.get("name") or "").lower(), int(d["id"])))
    devices = [
        {
            "id": d["id"],
            "name": d["name"],
            "type": d["group"],
            "org_id": d["org_id"],
            "status": d["status"],
            "state": d["state"],
            "fail": d["counts"]["Fail"],
            "needs_review": d["counts"]["Needs review"],
            "exception": d["counts"]["Exception"],
            "pass": d["counts"]["Pass"],
            "na": d["counts"]["N/A"],
            "total": d["total"],
            "undated_exceptions": d["undated"],
        }
        for d in devs_raw
    ]

    # Controls (alphabetical by standard, control_id)
    ctrls_raw = devicecomp.controls(assets, rowmap)
    ctrls_raw.sort(key=lambda c: ((c.get("standard") or "").lower(), (c.get("control_id") or "").lower()))
    controls = []
    for c in ctrls_raw:
        card = c.get("card") or {}
        controls.append(
            {
                "standard": c["standard"],
                "control_id": c["control_id"],
                "title": _redact(c.get("title") or card.get("title") or ""),
                "severity": c.get("severity") or "",
                "status": c["status"],
                "state": c["state"],
                "note": c.get("note") or "",
                "devices_total": c["device_count"],
                "devices_failing": len(c.get("failing") or []),
                "failing_devices": sorted(c.get("failing") or [], key=str.lower),
                "checked": c.get("checked") or "",
                "plain_summary": _redact(card.get("plain") or ""),
            }
        )

    # Findings / per-device control rows (alphabetical by device, standard, control_id)
    findings = []
    proofs = []
    for aid in aids:
        aname = names[aid]
        for r in rowmap.get(aid, []):
            exc = r.get("exception")
            exc_out = None
            if exc:
                exc_out = {
                    "kind": exc.get("kind") or "",
                    "approved": bool(exc.get("approved")),
                    "expires": exc.get("expires") or "",
                    "why": _redact(exc.get("why") or ""),
                }
                if include_pii:
                    exc_out["by"] = exc.get("by") or ""
            p = r.get("proof")
            proof_sha = ""
            proof_path = ""
            if p:
                proof_sha = p.get("sha256") or ""
                proof_path = f"evidence/{_slug(aname)}__{_slug(r['standard'])}__{_slug(r['control_id'])}.txt"
                proofs.append(
                    {
                        "path": proof_path,
                        "device": aname,
                        "asset_id": aid,
                        "standard": r["standard"],
                        "control_id": r["control_id"],
                        "status": r["status"],
                        "state": r["state"],
                        "check": _redact(p.get("check") or ""),
                        "verdict": p.get("verdict") or "",
                        "reason": _redact(p.get("reason") or ""),
                        "excerpt": _redact(p.get("excerpt") or ""),
                        "sha256": proof_sha,
                    }
                )
            findings.append(
                {
                    "asset_id": aid,
                    "device": aname,
                    "source": r["source"],
                    "standard": r["standard"],
                    "control_id": r["control_id"],
                    "title": _redact(r.get("title") or ""),
                    "severity": r.get("severity") or "",
                    "status": r["status"],
                    "state": r["state"],
                    "note": r.get("note") or "",
                    "checked": r.get("checked") or "",
                    "exception_expires": (exc_out or {}).get("expires", ""),
                    "exception_by": (exc_out or {}).get("by", "") if include_pii else "",
                    "proof_sha256": proof_sha,
                    "proof_file": proof_path,
                }
            )
    findings.sort(key=lambda f: (f["device"].lower(), f["standard"].lower(), f["control_id"].lower(), f["source"].lower()))
    proofs.sort(key=lambda p: p["path"].lower())
    # Deduplicate proof filenames deterministically if two sources share (device, standard, control)
    seen_paths: dict[str, int] = {}
    for p in proofs:
        base = p["path"]
        n = seen_paths.get(base, 0) + 1
        seen_paths[base] = n
        if n > 1:
            p["path"] = base[:-4] + f"_{n}.txt"

    # Exceptions & POA&M (scoped to visible devices when filtered)
    scoped_names = {n.lower() for n in names.values()}
    ex_raw = devicecomp.exceptions({"username": requester, "is_platform_admin": True}, today=today)
    exceptions = []
    for e in ex_raw:
        where = e.get("where") or ""
        if asset_id is not None and where.lower() not in scoped_names:
            continue
        if (org_id is not None or allowed is not None) and where and where.lower() not in scoped_names:
            continue
        row = {
            "kind": e.get("kind") or "",
            "item": _redact(e.get("item") or ""),
            "device": where,
            "due": e.get("due") or "",
            "status": e.get("state") or "",
            "note": e.get("note") or "",
            "reason": _redact(e.get("why") or ""),
        }
        if include_pii:
            row["by"] = e.get("by") or ""
        exceptions.append(row)
    exceptions.sort(key=lambda e: (e["kind"].lower(), e["item"].lower(), e["device"].lower()))

    from .. import meta
    bi = meta.build_info()
    created_utc = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    scope = {
        "customer_id": scope_org["id"] if scope_org else None,
        "customer": scope_org["name"] if scope_org else "All customers in scope",
        "device_id": scope_asset["id"] if scope_asset else None,
        "device": scope_asset["name"] if scope_asset else None,
    }
    summary = {
        "package": "MMIT Compliance Auditor Export",
        "format": 1,
        "created_utc": created_utc,
        "pii_included": bool(include_pii),
        "scope": scope,
        "generator": {
            "app": bi.get("app_name") or "MMIT",
            "version": bi.get("version") or "",
            "commit": bi.get("git_commit") or "",
        },
        "score_percent": score,
        "counts": counts,
        "totals": {
            "devices": len(devices),
            "controls": len(controls),
            "findings": len(findings),
            "exceptions_poam": len(exceptions),
            "proofs": len(proofs),
            "undated_exceptions": sum(d["undated_exceptions"] for d in devices),
        },
    }
    if include_pii and requester:
        summary["prepared_by"] = requester

    cw_data = []
    ov_data = []
    fti_marking = None
    eff_oid = scope_org["id"] if scope_org else org_id
    try:
        from ..p4 import crosswalks as _cw
        if eff_oid is not None:
            for item in _cw.list_crosswalks_summary(int(eff_oid), only_enabled=True):
                cw_data.append(_cw.evaluate_crosswalk(item["key"], int(eff_oid)))
            for item in _cw.list_overlays_summary(int(eff_oid), only_enabled=True):
                ov_data.append(_cw.evaluate_overlay(item["key"], int(eff_oid)))
            fti_marking = _cw.fti_marking_for_org(int(eff_oid))
    except Exception:
        pass
    if fti_marking:
        summary["classification_marking"] = fti_marking

    return {
        "summary": summary,
        "devices": devices,
        "controls": controls,
        "findings": findings,
        "exceptions": exceptions,
        "proofs": proofs,
        "crosswalks": cw_data,
        "overlays": ov_data,
        "fti_marking": fti_marking,
        "include_pii": bool(include_pii),
    }


def build_pdf(bundle: dict) -> bytes:
    """Render an offline executive summary PDF with reportlab (DejaVu Sans / Helvetica fallback)."""
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import letter
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.lib.units import inch
    from reportlab.platypus import BaseDocTemplate, Frame, PageTemplate, Paragraph, Spacer, Table, TableStyle
    from .. import exports_pdf

    reg, bold = exports_pdf.fonts()
    s = bundle["summary"]
    scope = s["scope"]
    counts = s["counts"]
    totals = s["totals"]

    buf = io.BytesIO()
    doc = BaseDocTemplate(
        buf,
        pagesize=letter,
        leftMargin=0.55 * inch,
        rightMargin=0.55 * inch,
        topMargin=0.65 * inch,
        bottomMargin=0.55 * inch,
        title="Compliance Auditor Executive Summary",
        invariant=1,
    )
    doc._mmit_title = "Compliance Auditor Executive Summary"
    doc._mmit_font = bold
    doc.addPageTemplates(
        [
            PageTemplate(
                id="p",
                frames=[
                    Frame(
                        doc.leftMargin,
                        doc.bottomMargin,
                        doc.width,
                        doc.height,
                        id="f",
                        leftPadding=0,
                        rightPadding=0,
                        topPadding=0,
                        bottomPadding=0,
                    )
                ],
            )
        ]
    )

    h1 = ParagraphStyle("h1", fontName=bold, fontSize=14, leading=18, spaceAfter=4, textColor=colors.HexColor("#10243e"))
    h2 = ParagraphStyle("h2", fontName=bold, fontSize=10.5, leading=14, spaceBefore=10, spaceAfter=4, textColor=colors.HexColor("#10243e"))
    meta_st = ParagraphStyle("meta", fontName=reg, fontSize=8, leading=11, textColor=colors.HexColor("#334155"))
    cell = ParagraphStyle("cell", fontName=reg, fontSize=7.5, leading=9.5)
    cell_r = ParagraphStyle("cell_r", parent=cell, alignment=2)
    head = ParagraphStyle("head", fontName=bold, fontSize=7.5, leading=9.5)
    mono = ParagraphStyle("mono", fontName=reg, fontSize=7, leading=9, textColor=colors.HexColor("#1e293b"))

    def _tbl(data, widths):
        t = Table(data, colWidths=widths, repeatRows=1)
        t.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#dbe4f0")),
                    ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#94a3b8")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
                    ("LEFTPADDING", (0, 0), (-1, -1), 4),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 4),
                    ("TOPPADDING", (0, 0), (-1, -1), 3),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
                ]
            )
        )
        return t

    W = doc.width
    scope_desc = scope["customer"] + (f" / Device: {scope['device']}" if scope.get("device") else "")
    prep_line = f" &nbsp; <b>Prepared by:</b> {escape(s['prepared_by'])}" if s.get("prepared_by") else ""
    score_str = f"{s['score_percent']}%" if s["score_percent"] is not None else "No scored checks"

    fti_marking = bundle.get("fti_marking") or s.get("classification_marking")
    flow = []
    if fti_marking:
        fti_st = ParagraphStyle("fti", fontName=bold, fontSize=9.5, leading=13, spaceAfter=6, textColor=colors.HexColor("#991b1b"))
        flow.append(Paragraph(escape(fti_marking), fti_st))
    flow += [
        Paragraph("Compliance Auditor Executive Summary", h1),
        Paragraph(
            f"<b>Scope:</b> {escape(scope_desc)} &nbsp; <b>Generated (UTC):</b> {escape(s['created_utc'])}{prep_line}<br/>"
            f"<b>Generator:</b> {escape(s['generator']['app'])} {escape(s['generator']['version'])} "
            f"(build {escape(str(s['generator']['commit']))}) &nbsp; "
            f"<b>Personal details:</b> {'Included' if s['pii_included'] else 'Omitted'}",
            meta_st,
        ),
        Spacer(1, 6),
        Paragraph("Executive Posture Summary", h2),
        Paragraph(
            "Every status uses the single compliance rule: active dated Exception, then undated approved exception "
            "(Needs review), then Fail, then Needs review, then Pass, then N/A. Active dated Exceptions and N/A are excluded from the score.",
            meta_st,
        ),
        Spacer(1, 4),
        _tbl(
            [
                [Paragraph("Metric", head), Paragraph("Value", head), Paragraph("Status", head), Paragraph("Count", head)],
                [Paragraph("Compliance score", cell), Paragraph(escape(score_str), cell_r), Paragraph("Fail", cell), Paragraph(str(counts["Fail"]), cell_r)],
                [Paragraph("Devices in scope", cell), Paragraph(str(totals["devices"]), cell_r), Paragraph("Needs review", cell), Paragraph(str(counts["Needs review"]), cell_r)],
                [Paragraph("Controls evaluated", cell), Paragraph(str(totals["controls"]), cell_r), Paragraph("Exception", cell), Paragraph(str(counts["Exception"]), cell_r)],
                [Paragraph("Total checks", cell), Paragraph(str(totals["findings"]), cell_r), Paragraph("Pass", cell), Paragraph(str(counts["Pass"]), cell_r)],
                [Paragraph("Undated exceptions needing review", cell), Paragraph(str(totals["undated_exceptions"]), cell_r), Paragraph("N/A", cell), Paragraph(str(counts["N/A"]), cell_r)],
            ],
            [W * 0.32, W * 0.18, W * 0.32, W * 0.18],
        ),
    ]

    # Device rollup
    flow.append(Paragraph(f"Devices in Scope ({len(bundle['devices'])})", h2))
    if bundle["devices"]:
        drows = [[Paragraph(x, head) for x in ("Device", "Type", "Status", "Fail", "Review", "Exc", "Pass", "N/A")]]
        for d in bundle["devices"][:200]:
            drows.append(
                [
                    Paragraph(escape(d["name"])[:60], cell),
                    Paragraph(escape(d["type"])[:24], cell),
                    Paragraph(escape(d["status"]), cell),
                    Paragraph(str(d["fail"]), cell_r),
                    Paragraph(str(d["needs_review"]), cell_r),
                    Paragraph(str(d["exception"]), cell_r),
                    Paragraph(str(d["pass"]), cell_r),
                    Paragraph(str(d["na"]), cell_r),
                ]
            )
        flow.append(_tbl(drows, [W * 0.25, W * 0.16, W * 0.17, W * 0.08, W * 0.09, W * 0.08, W * 0.09, W * 0.08]))
    else:
        flow.append(Paragraph("No devices in scope.", meta_st))

    # Controls summary
    flow.append(Paragraph(f"Controls Summary ({len(bundle['controls'])})", h2))
    if bundle["controls"]:
        crows = [[Paragraph(x, head) for x in ("Standard", "Control", "Title", "Status", "Failing / Total", "Note")]]
        for c in bundle["controls"][:250]:
            crows.append(
                [
                    Paragraph(escape(c["standard"])[:24], cell),
                    Paragraph(escape(c["control_id"])[:24], cell),
                    Paragraph(escape(c["title"])[:100], cell),
                    Paragraph(escape(c["status"]), cell),
                    Paragraph(f"{c['devices_failing']} / {c['devices_total']}", cell_r),
                    Paragraph(escape(c["note"])[:48], cell),
                ]
            )
        flow.append(_tbl(crows, [W * 0.14, W * 0.14, W * 0.30, W * 0.13, W * 0.12, W * 0.17]))
    else:
        flow.append(Paragraph("No controls evaluated yet.", meta_st))

    # Exceptions & POA&M
    flow.append(Paragraph(f"Exceptions and Action Items ({len(bundle['exceptions'])})", h2))
    if bundle["exceptions"]:
        cols = ("Type", "Item", "Device", "Due", "Status", "Note") + (("By",) if bundle["include_pii"] else ())
        erows = [[Paragraph(x, head) for x in cols]]
        for e in bundle["exceptions"][:150]:
            row = [
                Paragraph(escape(e["kind"])[:24], cell),
                Paragraph(escape(e["item"])[:90], cell),
                Paragraph(escape(e["device"])[:30], cell),
                Paragraph(escape(e["due"])[:16], cell),
                Paragraph(escape(e["status"])[:20], cell),
                Paragraph(escape(e["note"])[:40], cell),
            ]
            if bundle["include_pii"]:
                row.append(Paragraph(escape(e.get("by") or "")[:24], cell))
            erows.append(row)
        widths = [W * 0.13, W * 0.27, W * 0.15, W * 0.11, W * 0.12, W * 0.12, W * 0.10] if bundle["include_pii"] else [W * 0.14, W * 0.31, W * 0.16, W * 0.12, W * 0.13, W * 0.14]
        flow.append(_tbl(erows, widths))
    else:
        flow.append(Paragraph("No exceptions or action items in scope.", meta_st))

    # Enabled Framework Crosswalks & Overlays
    cws = bundle.get("crosswalks") or []
    ovs = bundle.get("overlays") or []
    if cws or ovs:
        flow.append(Paragraph("Enabled Framework Crosswalks & Overlays", h2))
        cw_rows = [[Paragraph("Type", head), Paragraph("Framework", head), Paragraph("Version", head), Paragraph("Coverage", head), Paragraph("Satisfied / Total", head)]]
        for c in cws:
            cw_rows.append([
                Paragraph("Crosswalk", cell),
                Paragraph(escape(c.get("short_title") or c.get("title", "")), cell),
                Paragraph(escape(c.get("version", "")), cell),
                Paragraph(f"{c.get('coverage_pct', 0)}%", cell_r),
                Paragraph(f"{c.get('counts', {}).get('satisfied', 0)} / {c.get('total', 0)}", cell_r),
            ])
        for o in ovs:
            cw_rows.append([
                Paragraph("Overlay", cell),
                Paragraph(escape(o.get("title", "")), cell),
                Paragraph(escape(o.get("version", "")), cell),
                Paragraph(f"{o.get('coverage_pct', 0)}%", cell_r),
                Paragraph(f"{o.get('counts', {}).get('satisfied', 0)} / {o.get('total', 0)}", cell_r),
            ])
        flow.append(_tbl(cw_rows, [W * 0.14, W * 0.36, W * 0.18, W * 0.14, W * 0.18]))
        flow.append(Spacer(1, 6))

    # Redacted failing evidence proofs
    fail_proofs = [p for p in bundle["proofs"] if p["state"] == "fail"]
    if fail_proofs:
        flow.append(Paragraph(f"Redacted Failing Evidence Proofs ({len(fail_proofs)})", h2))
        for p in fail_proofs[:40]:
            flow.append(
                Paragraph(
                    f"<b>{escape(p['device'])}</b> — {escape(p['standard'])} {escape(p['control_id'])} "
                    f"({escape(p['check'])}, {escape(p['verdict'])})"
                    + (f" · SHA-256: {escape(p['sha256'][:16])}..." if p["sha256"] else ""),
                    cell,
                )
            )
            if p["reason"]:
                flow.append(Paragraph(escape(p["reason"])[:260], meta_st))
            if p["excerpt"]:
                flow.append(Paragraph(escape(p["excerpt"][:400]).replace("\n", "<br/>"), mono))
            flow.append(Spacer(1, 3))

    from reportlab.pdfgen import canvas as _rl_canvas
    class _AudCanvas(_rl_canvas.Canvas):
        def __init__(self, *a, **k):
            super().__init__(*a, **k); self._saved = []
        def showPage(self):
            self._saved.append(dict(self.__dict__)); self._startPage()
        def save(self):
            total = len(self._saved)
            for st in self._saved:
                self.__dict__.update(st)
                self.setFont(reg, 7.5)
                self.setFillColor(colors.HexColor("#475569"))
                self.drawString(0.55 * inch, 0.35 * inch, fti_marking or "MMIT Compliance Auditor Export (offline)")
                self.drawRightString(letter[0] - 0.55 * inch, 0.35 * inch, f"Page {self._pageNumber} of {total}")
                super().showPage()
            super().save()
    doc.build(flow, canvasmaker=_AudCanvas)
    return buf.getvalue()


def build_zip(bundle: dict) -> tuple[bytes, dict]:
    """Build a deterministic, offline-first auditor ZIP with SHA256SUMS, manifest.json, manifest.sig and executive-summary.pdf."""
    from ..p4 import approvals

    pdf_bytes = build_pdf(bundle)
    payload: dict[str, bytes] = {}
    payload["executive-summary.pdf"] = pdf_bytes
    payload["summary.json"] = _json_bytes(bundle["summary"])

    payload["devices.json"] = _json_bytes(bundle["devices"])
    payload["devices.csv"] = _csv_bytes(
        bundle["devices"],
        ["id", "name", "type", "org_id", "status", "fail", "needs_review", "exception", "pass", "na", "total", "undated_exceptions"],
    )

    payload["controls.json"] = _json_bytes(bundle["controls"])
    payload["controls.csv"] = _csv_bytes(
        [dict(c, failing_devices="; ".join(c["failing_devices"])) for c in bundle["controls"]],
        ["standard", "control_id", "title", "severity", "status", "note", "devices_failing", "devices_total", "failing_devices", "checked"],
    )

    fcols = ["asset_id", "device", "source", "standard", "control_id", "title", "severity", "status", "note", "checked", "exception_expires", "proof_sha256", "proof_file"]
    if bundle["include_pii"]:
        fcols.insert(fcols.index("proof_sha256"), "exception_by")
    payload["findings.json"] = _json_bytes(bundle["findings"])
    payload["findings.csv"] = _csv_bytes(bundle["findings"], fcols)

    ecols = ["kind", "item", "device", "due", "status", "note", "reason"] + (["by"] if bundle["include_pii"] else [])
    payload["exceptions-poam.json"] = _json_bytes(bundle["exceptions"])
    payload["exceptions-poam.csv"] = _csv_bytes(bundle["exceptions"], ecols)
    if bundle.get("crosswalks"):
        payload["crosswalks.json"] = _json_bytes(bundle["crosswalks"])
    if bundle.get("overlays"):
        payload["overlays.json"] = _json_bytes(bundle["overlays"])
    fti_marking = bundle.get("fti_marking") or bundle["summary"].get("classification_marking")
    if fti_marking:
        hdr = f"# {fti_marking}\n".encode("utf-8")
        for k in list(payload):
            if k.endswith(".csv"):
                payload[k] = hdr + payload[k]

    for p in bundle["proofs"]:
        lines = [
            f"Device: {p['device']}",
            f"Standard: {p['standard']}",
            f"Control: {p['control_id']}",
            f"Status: {p['status']}",
            f"Check: {p['check']} ({p['verdict']})",
        ]
        if p["sha256"]:
            lines.append(f"Source Evidence SHA-256: {p['sha256']}")
        if p["reason"]:
            lines.append(f"Reason: {p['reason']}")
        if p["excerpt"]:
            lines += ["", "--- Redacted Excerpt ---", p["excerpt"]]
        payload[p["path"]] = ("\n".join(lines) + "\n").encode("utf-8")

    alg = approvals.active_alg()
    readme = (
        "MMIT Compliance Auditor Export\n"
        "==============================\n\n"
        "Status rule (single source of truth):\n"
        "  1. Exception    - approved exception with an unexpired review date\n"
        "  2. Needs review - approved exception with no review date (flagged 'Exception needs a review date')\n"
        "  3. Fail         - any failing check or evidence result\n"
        "  4. Needs review - stale evidence or no result recorded\n"
        "  5. Pass         - passing result(s) with no failures\n"
        "  6. N/A          - all results not applicable\n\n"
        "Files:\n"
        "  executive-summary.pdf   Offline executive summary report\n"
        "  summary.json            Scope, score, and status counts\n"
        "  devices.csv / .json     Per-device compliance rollup (alphabetical)\n"
        "  controls.csv / .json    Per-control rollup across devices (alphabetical)\n"
        "  findings.csv / .json    All per-device control evaluations (alphabetical)\n"
        "  exceptions-poam.*       Exceptions and action items\n"
        "  evidence/*.txt          Redacted evidence proofs (secrets masked)\n"
        "  SHA256SUMS              SHA-256 digests (verify with: sha256sum -c SHA256SUMS)\n"
        "  manifest.json           Structured file manifest with SHA-256 and sizes\n"
        f"  manifest.sig            {alg} signature (base64) over manifest.json\n"
    ).encode("utf-8")
    if fti_marking:
        readme = f"*** {fti_marking} ***\n\n".encode("utf-8") + readme
    payload["README.txt"] = readme

    file_entries = []
    sha_lines = []
    for path in sorted(payload):
        data = payload[path]
        digest = hashlib.sha256(data).hexdigest()
        file_entries.append({"path": path, "sha256": digest, "size": len(data)})
        sha_lines.append(f"{digest}  {path}")
    sha_bytes = ("\n".join(sha_lines) + "\n").encode("utf-8")

    manifest = {
        "package": "MMIT Compliance Auditor Export",
        "format": 1,
        "created_utc": bundle["summary"]["created_utc"],
        "pii_included": bundle["summary"]["pii_included"],
        "scope": bundle["summary"]["scope"],
        "generator": bundle["summary"]["generator"],
        "score_percent": bundle["summary"]["score_percent"],
        "counts": bundle["summary"]["counts"],
        "signature": {"alg": alg, "file": "manifest.sig", "public_key": "/approvals/pubkey.pem?alg=" + alg},
        "files": file_entries,
    }
    if fti_marking:
        manifest["classification_marking"] = fti_marking
    if bundle["summary"].get("prepared_by"):
        manifest["prepared_by"] = bundle["summary"]["prepared_by"]
    mbytes = _json_bytes(manifest)
    sig_b64 = approvals.sign_bytes(mbytes, alg)[1].encode("utf-8")

    all_entries = dict(payload)
    all_entries["SHA256SUMS"] = sha_bytes
    all_entries["manifest.json"] = mbytes
    all_entries["manifest.sig"] = sig_b64

    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(all_entries):
            zi = zipfile.ZipInfo(filename=path, date_time=_FIXED_ZIP_TIME)
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = 0o644 << 16
            zf.writestr(zi, all_entries[path])
    return zbuf.getvalue(), manifest


def verify_zip(data: bytes) -> dict:
    """Verify manifest.json, manifest.sig, SHA256SUMS, and every file's SHA-256."""
    from ..p4 import approvals
    out = {"ok": False, "signature_ok": False, "files_checked": 0, "problems": []}
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except Exception:
        out["problems"].append("not a zip file")
        return out
    names = set(zf.namelist())
    for req in ("manifest.json", "manifest.sig", "SHA256SUMS"):
        if req not in names:
            out["problems"].append(f"missing {req}")
    if out["problems"]:
        return out
    mbytes = zf.read("manifest.json")
    try:
        man = json.loads(mbytes)
    except Exception:
        out["problems"].append("manifest.json is not valid JSON")
        return out
    alg = ((man.get("signature") or {}).get("alg")) or "Ed25519"
    st = approvals.verify_bytes(mbytes, zf.read("manifest.sig").decode().strip(), alg)
    out["signature_alg"] = alg
    out["signature_status"] = st
    out["signature_ok"] = st == "ok"
    if st == "bad":
        out["problems"].append("manifest signature mismatch")

    listed = {}
    for f in man.get("files") or []:
        p = f["path"]
        listed[p] = f["sha256"]
        if p not in names:
            out["problems"].append(f"missing: {p}")
            continue
        actual = hashlib.sha256(zf.read(p)).hexdigest()
        if actual != f["sha256"]:
            out["problems"].append(f"hash mismatch: {p}")
        out["files_checked"] += 1

    # Verify SHA256SUMS matches manifest
    sha_map = {}
    for ln in zf.read("SHA256SUMS").decode("utf-8", "replace").splitlines():
        if not ln.strip():
            continue
        parts = ln.split("  ", 1)
        if len(parts) != 2:
            out["problems"].append(f"bad SHA256SUMS line: {ln[:60]}")
            continue
        sha_map[parts[1]] = parts[0]
    if sha_map != listed:
        out["problems"].append("SHA256SUMS does not match manifest.json")

    extra = names - set(listed) - {"manifest.json", "manifest.sig", "SHA256SUMS"}
    for e in sorted(extra):
        out["problems"].append(f"unlisted file: {e}")
    out["ok"] = st in ("ok", "unverifiable in FIPS mode") and not out["problems"]
    return out


def filename(kind: str, bundle: dict) -> str:
    sc = bundle["summary"]["scope"]
    part = _slug(sc["device"]) if sc.get("device") else _slug(sc["customer"])
    day = dt.date.today().isoformat()
    ext = "zip" if kind == "zip" else "pdf"
    return f"compliance-auditor-export_{part}_{day}.{ext}"
