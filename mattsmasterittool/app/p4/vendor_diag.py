"""Vendor Support Case One-Click Diagnostics & Tech-Support Bundle Pull (0.65).

Pulls bounded, secret-redacted diagnostic artifacts (saved config backup, recent alerts/findings,
agent telemetry snapshot, and live read-only vendor diagnostics for PAN-OS, FortiGate, F5 BIG-IP,
pfSense, Junos, and Cisco IOS-XE) and attaches a SHA-256-manifested .tar.gz bundle directly to a
Vendor Support Case (/cases/{cid}).
"""
from __future__ import annotations
from ..certauto.acr.adapters._ssh_chan import exec_validated_ssh

import hashlib
import io
import json
import os
import re
import tarfile
import urllib.parse
from pathlib import Path

import httpx
from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import FileResponse

from ..db import DATA_DIR, ex, now, q
from ..main import audit, require, user
from ..main_p2 import go

router = APIRouter()
VEDIT = ("Network", "Server", "Finance", "ISSO")
MAX_BUNDLE_BYTES = 10 * 1024 * 1024  # 10 MiB hard cap per diagnostic archive
MAX_ARTIFACT_BYTES = 2 * 1024 * 1024  # 2 MiB per individual artifact

SCHEMA = """
CREATE TABLE IF NOT EXISTS vendor_case_diag(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER NOT NULL,
    asset_id INTEGER,
    vendor_kind TEXT DEFAULT '',
    filename TEXT NOT NULL,
    file_path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    size_bytes INTEGER DEFAULT 0,
    artifact_count INTEGER DEFAULT 0,
    live_collected INTEGER DEFAULT 0,
    summary TEXT DEFAULT '',
    created_by TEXT DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_vcd_case ON vendor_case_diag(case_id, id DESC);
"""

# Secret redaction patterns applied to every diagnostic artifact before archiving.
_REDACT_PATTERNS = [
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"), "[REDACTED-PRIVATE-KEY]"),
    (re.compile(r"(?im)^(\s*(?:set\s+)?(?:password|enc-password|passwd|private-key|pre-shared-key|psksecret|secret|api[-_]?key|auth[-_]?token|community|snmp-community|passphrase)\s*(?:[:=]|is)?\s*)(\S.*)$"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(<(?:phash|password|private-key|pre-shared-key|key|secret|community)>)([^<]+)(</(?:phash|password|private-key|pre-shared-key|key|secret|community)>)"), r"\1[REDACTED]\3"),
    (re.compile(r"(?i)(Authorization\s*:\s*(?:Bearer|Basic)\s+)(\S+)"), r"\1[REDACTED]"),
]

def redact_diagnostics(text: str) -> str:
    """Scrub private keys, passwords, PSKs, API keys, and SNMP communities from diagnostic text."""
    if not text:
        return ""
    out = text
    for pat, repl in _REDACT_PATTERNS:
        out = pat.sub(repl, out)
    return out


def _detect_vendor_kind(asset: dict, target: dict | None = None) -> str:
    raw = " ".join([
        (target or {}).get("vendor") or "",
        asset.get("vendor") or "",
        asset.get("os_ver") or asset.get("os") or "",
        asset.get("model") or "",
        asset.get("type") or "",
    ]).lower()
    if any(k in raw for k in ("palo", "panos", "pan-os", "pa-440", "pa-vm", "panorama")):
        return "panos"
    if any(k in raw for k in ("forti", "fgt", "fortigate", "fortios")):
        return "fortigate"
    if any(k in raw for k in ("f5", "big-ip", "bigip", "tmos")):
        return "f5"
    if "pfsense" in raw:
        return "pfsense"
    if any(k in raw for k in ("juniper", "junos", "srx", "vsrx", "ex-", "qfx")):
        return "junos"
    if any(k in raw for k in ("cisco", "ios-xe", "iosxe", "c8000", "c8kv", "catalyst", "csr")):
        return "iosxe"
    if any(k in raw for k in ("mikrotik", "routeros", "chr")):
        return "mikrotik"
    if "vyos" in raw:
        return "vyos"
    if any(k in raw for k in ("windows", "win20", "server 20")):
        return "windows"
    if any(k in raw for k in ("linux", "ubuntu", "fedora", "rocky", "rhel", "debian")):
        return "linux"
    return "generic"


def _collect_panos(host: str, port: int, creds: dict, verify_tls: bool, timeout: float = 12.0) -> dict[str, str]:
    api_key = creds.get("api_key") or ""
    if not api_key:
        raise RuntimeError("PAN-OS saved connection has no API key")
    base = f"https://{host}:{port or 443}/api/"
    cmds = {
        "panos_system_info.xml": "<show><system><info></info></system></show>",
        "panos_system_resources.xml": "<show><system><resources></resources></system></show>",
        "panos_ha_state.xml": "<show><high-availability><state></state></high-availability></show>",
        "panos_routing_summary.xml": "<show><routing><summary></summary></routing></show>",
        "panos_session_info.xml": "<show><session><info></info></session></show>",
    }
    artifacts: dict[str, str] = {}
    with httpx.Client(verify=verify_tls, timeout=timeout) as client:
        for fname, cmd in cmds.items():
            r = client.get(base, params={"type": "op", "cmd": cmd}, headers={"X-PAN-KEY": api_key})
            if r.status_code == 200:
                artifacts[fname] = redact_diagnostics(r.text[:MAX_ARTIFACT_BYTES])
        cfg = client.get(base, params={"type": "config", "action": "show"}, headers={"X-PAN-KEY": api_key})
        if cfg.status_code == 200:
            artifacts["panos_running_config_redacted.xml"] = redact_diagnostics(cfg.text[:MAX_ARTIFACT_BYTES])
    return artifacts


def _collect_fortigate(host: str, port: int, creds: dict, verify_tls: bool, timeout: float = 12.0) -> dict[str, str]:
    api_key = creds.get("api_key") or creds.get("token") or ""
    if not api_key:
        raise RuntimeError("FortiGate saved connection has no API key")
    base = f"https://{host}:{port or 443}"
    headers = {"Authorization": f"Bearer {api_key}"}
    endpoints = {
        "fortigate_system_status.json": "/api/v2/monitor/system/status",
        "fortigate_resource_usage.json": "/api/v2/monitor/system/resource/usage",
        "fortigate_interfaces.json": "/api/v2/monitor/system/interface",
        "fortigate_routes_ipv4.json": "/api/v2/monitor/router/ipv4",
        "fortigate_ha_checksums.json": "/api/v2/monitor/system/ha-checksums",
    }
    artifacts: dict[str, str] = {}
    with httpx.Client(verify=verify_tls, timeout=timeout, headers=headers) as client:
        for fname, path in endpoints.items():
            r = client.get(base + path)
            if r.status_code == 200:
                artifacts[fname] = redact_diagnostics(r.text[:MAX_ARTIFACT_BYTES])
        bak = client.get(base + "/api/v2/monitor/system/config/backup", params={"scope": "global"})
        if bak.status_code == 200:
            artifacts["fortigate_config_redacted.conf"] = redact_diagnostics(bak.text[:MAX_ARTIFACT_BYTES])
    return artifacts


def _collect_f5(host: str, port: int, creds: dict, verify_tls: bool, timeout: float = 12.0) -> dict[str, str]:
    user_name = creds.get("username") or ""
    password = creds.get("password") or ""
    if not (user_name and password):
        raise RuntimeError("F5 BIG-IP saved connection has no username/password")
    base = f"https://{host}:{port or 443}"
    endpoints = {
        "f5_sys_version.json": "/mgmt/tm/sys/version",
        "f5_sys_failover.json": "/mgmt/tm/sys/failover",
        "f5_ltm_virtuals.json": "/mgmt/tm/ltm/virtual",
        "f5_ltm_pools.json": "/mgmt/tm/ltm/pool",
        "f5_crypto_certs.json": "/mgmt/tm/sys/crypto/cert",
    }
    artifacts: dict[str, str] = {}
    with httpx.Client(verify=verify_tls, timeout=timeout, auth=(user_name, password)) as client:
        for fname, path in endpoints.items():
            r = client.get(base + path)
            if r.status_code == 200:
                artifacts[fname] = redact_diagnostics(r.text[:MAX_ARTIFACT_BYTES])
    return artifacts


def _collect_ssh(vendor_kind: str, host: str, port: int, creds: dict, timeout: float = 15.0) -> dict[str, str]:
    import paramiko

    user_name = creds.get("username") or ""
    password = creds.get("password") or ""
    if not user_name:
        raise RuntimeError(f"{vendor_kind} SSH saved connection has no username")
    cmds_map = {
        "pfsense": {
            "pfsense_uname.txt": "uname -a",
            "pfsense_pfctl_info.txt": "pfctl -si",
            "pfsense_routes.txt": "netstat -rn",
            "pfsense_interfaces.txt": "ifconfig -a",
        },
        "junos": {
            "junos_version.txt": "show version | no-more",
            "junos_hardware.txt": "show chassis hardware | no-more",
            "junos_interfaces.txt": "show interfaces terse | no-more",
            "junos_routes.txt": "show route summary | no-more",
        },
        "iosxe": {
            "iosxe_version.txt": "show version",
            "iosxe_inventory.txt": "show inventory",
            "iosxe_interfaces.txt": "show ip interface brief",
            "iosxe_routes.txt": "show ip route summary",
        },
        "mikrotik": {
            "mikrotik_resource.txt": "/system resource print",
            "mikrotik_interfaces.txt": "/interface print brief",
            "mikrotik_addresses.txt": "/ip address print",
            "mikrotik_routes.txt": "/ip route print count-only",
        },
        "vyos": {
            "vyos_version.txt": "/opt/vyatta/bin/vyatta-op-cmd-wrapper show version",
            "vyos_interfaces.txt": "/opt/vyatta/bin/vyatta-op-cmd-wrapper show interfaces",
            "vyos_routes.txt": "/opt/vyatta/bin/vyatta-op-cmd-wrapper show ip route summary",
            "vyos_uptime.txt": "/opt/vyatta/bin/vyatta-op-cmd-wrapper show system uptime",
        },
    }
    cmds = cmds_map.get(vendor_kind) or {"device_info.txt": "uname -a"}
    artifacts: dict[str, str] = {}
    from .. import sshpin
    cli = paramiko.SSHClient()
    sshpin.apply(cli, host, port or 22)
    try:
        cli.connect(host, port=port or 22, username=user_name, password=password, timeout=timeout, allow_agent=False, look_for_keys=False)
        for fname, cmd in cmds.items():
            _, stdout, stderr = exec_validated_ssh(cli, cmd, timeout=timeout)
            out = stdout.read(MAX_ARTIFACT_BYTES).decode("utf-8", errors="replace")
            err = stderr.read(65536).decode("utf-8", errors="replace")
            body = out if out.strip() else err
            if body.strip():
                artifacts[fname] = redact_diagnostics(body[:MAX_ARTIFACT_BYTES])
    finally:
        cli.close()
    return artifacts


def collect_live_diagnostics(vendor_kind: str, host: str, port: int, creds: dict, verify_tls: bool = False) -> dict[str, str]:
    """Run read-only vendor diagnostic commands against a reachable device. Returns {filename: redacted_text}."""
    if vendor_kind == "panos":
        return _collect_panos(host, port or 443, creds, verify_tls)
    if vendor_kind == "fortigate":
        return _collect_fortigate(host, port or 443, creds, verify_tls)
    if vendor_kind == "f5":
        return _collect_f5(host, port or 443, creds, verify_tls)
    if vendor_kind in ("pfsense", "junos", "iosxe", "mikrotik", "vyos"):
        return _collect_ssh(vendor_kind, host, port or 22, creds)
    return {}


def _diag_dir() -> Path:
    d = Path(DATA_DIR) / "vendor_diag"
    d.mkdir(parents=True, exist_ok=True)
    return d


def build_diagnostic_bundle(
    case_row: dict,
    asset: dict,
    include_backup: bool = True,
    include_live: bool = True,
    username: str = "system",
) -> dict:
    """Assemble, redact, archive, and record a SHA-256-manifested diagnostic bundle for a vendor case."""
    artifacts: dict[str, str] = {}
    notes: list[str] = []
    live_ok = False

    # 1. Case & Asset metadata
    meta = {
        "case_id": case_row["id"],
        "case_no": case_row.get("case_no") or "",
        "severity": case_row.get("severity") or "",
        "status": case_row.get("status") or "",
        "asset_id": asset["id"],
        "asset_name": asset.get("name") or "",
        "vendor": asset.get("vendor") or "",
        "model": asset.get("model") or "",
        "serial": asset.get("serial") or "",
        "os": asset.get("os_ver") or asset.get("os") or "",
        "collected_at": now(),
        "collected_by": username,
    }
    artifacts["00_case_asset_metadata.json"] = json.dumps(meta, indent=2)

    # 2. Recent alerts & open compliance findings
    alerts_rows = q("SELECT ts, severity, message FROM alerts WHERE message LIKE ? ORDER BY id DESC LIMIT 25", (f"%{asset['name']}%",))
    findings_rows = q("SELECT ref, severity, status, title, cve, ts FROM findings WHERE asset_id=? AND status!='Closed' ORDER BY id DESC LIMIT 50", (asset["id"],))
    artifacts["01_recent_alerts_and_findings.json"] = json.dumps({"alerts": alerts_rows, "open_findings": findings_rows}, indent=2)

    # 3. Latest saved config backup (if present)
    if include_backup:
        snap = q("SELECT id, ts, sha, source, note, body FROM cfg_versions WHERE asset_id=? ORDER BY id DESC LIMIT 1", (asset["id"],), one=True)
        if snap and snap.get("body"):
            artifacts["02_latest_config_backup_redacted.txt"] = redact_diagnostics(str(snap["body"])[:MAX_ARTIFACT_BYTES])
            notes.append(f"saved config backup #{snap['id']} ({snap['ts']})")

    # 4. Agent 2.5.0 telemetry snapshot (if host has agent telemetry)
    try:
        tel = q("SELECT ts, listeners_json, nics_json, routes_json, hygiene_json, certs_json FROM agent_telemetry WHERE asset_id=? ORDER BY id DESC LIMIT 1", (asset["id"],), one=True)
        if tel:
            artifacts["03_agent_telemetry_snapshot.json"] = redact_diagnostics(json.dumps(tel, indent=2)[:MAX_ARTIFACT_BYTES])
            notes.append(f"agent telemetry ({tel['ts']})")
    except Exception:
        pass

    # 5. Live vendor diagnostic pull via saved cfg_targets connection
    target = q("SELECT * FROM cfg_targets WHERE asset_id=?", (asset["id"],), one=True)
    vendor_kind = _detect_vendor_kind(asset, target)
    if include_live and target:
        try:
            from . import netcfg
            creds = netcfg._creds({**target, "asset_id": asset["id"]})
            host = (target.get("host") or asset.get("ip") or "").strip()
            port = int(target.get("port") or 0)
            verify_tls = bool(target.get("verify_tls"))
            if host and creds:
                live_arts = collect_live_diagnostics(vendor_kind, host, port, creds, verify_tls=verify_tls)
                if live_arts:
                    for k, v in live_arts.items():
                        artifacts[f"live_{k}"] = v
                    live_ok = True
                    notes.append(f"live {vendor_kind} diagnostics ({len(live_arts)} files)")
        except Exception as e:
            artifacts["live_collection_error.txt"] = f"Live diagnostic pull failed ({vendor_kind}): {type(e).__name__}: {str(e)[:300]}"
            notes.append(f"live pull skipped ({type(e).__name__})")
    elif include_live:
        notes.append("no saved API/SSH target (offline bundle)")

    # 6. Build SHA-256 manifest and bounded .tar.gz
    manifest_entries = []
    total_raw = 0
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for fname in sorted(artifacts):
            data = artifacts[fname].encode("utf-8", errors="replace")
            if total_raw + len(data) > MAX_BUNDLE_BYTES:
                data = data[: max(0, MAX_BUNDLE_BYTES - total_raw)]
            total_raw += len(data)
            info = tarfile.TarInfo(name=fname)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
            manifest_entries.append({"file": fname, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()})
        manifest_bytes = json.dumps({
            "schema": "mmit-vendor-diagnostics-v1",
            "case_id": case_row["id"],
            "asset_id": asset["id"],
            "vendor_kind": vendor_kind,
            "live_collected": live_ok,
            "redacted": True,
            "artifacts": manifest_entries,
        }, indent=2).encode("utf-8")
        minfo = tarfile.TarInfo(name="MANIFEST.json")
        minfo.size = len(manifest_bytes)
        tf.addfile(minfo, io.BytesIO(manifest_bytes))

    archive_bytes = buf.getvalue()
    sha = hashlib.sha256(archive_bytes).hexdigest()
    safe_asset = re.sub(r"[^a-zA-Z0-9._-]+", "-", (asset.get("name") or f"asset-{asset['id']}").strip())[:40]
    ts_slug = now().replace(":", "").replace("-", "").replace(" ", "_")[:15]
    filename = f"case-{case_row['id']}-{safe_asset}-diag-{ts_slug}.tar.gz"
    out_path = _diag_dir() / filename
    out_path.write_bytes(archive_bytes)
    try:
        os.chmod(out_path, 0o600)
    except OSError:
        pass

    summary = "; ".join(notes) if notes else "metadata & alerts bundle"
    did = ex(
        "INSERT INTO vendor_case_diag(case_id, asset_id, vendor_kind, filename, file_path, sha256, size_bytes, artifact_count, live_collected, summary, created_by, created_at) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
        (case_row["id"], asset["id"], vendor_kind, filename, str(out_path), sha, len(archive_bytes), len(manifest_entries), 1 if live_ok else 0, summary, username, now()),
    )
    return q("SELECT * FROM vendor_case_diag WHERE id=?", (did,), one=True)


def list_case_diags(case_id: int) -> list[dict]:
    return q("SELECT * FROM vendor_case_diag WHERE case_id=? ORDER BY id DESC", (int(case_id),))


@router.post("/cases/{cid}/pull-diagnostics")
def case_pull_diagnostics(
    cid: int,
    include_backup: str = Form("1"),
    include_live: str = Form("1"),
    u=Depends(user),
):
    from . import tenancy as ten

    require(u, *VEDIT)
    c = q("SELECT c.*, a.org_id aorg FROM vendor_cases c LEFT JOIN assets a ON a.id=c.asset_id WHERE c.id=?", (cid,), one=True)
    if not c:
        raise HTTPException(404, "Vendor case not found")
    if not c.get("asset_id"):
        raise HTTPException(400, "Link a device to this vendor case before pulling diagnostics")
    if not u.get("is_platform_admin"):
        ten.owned_write(u, c["aorg"])
    asset = q("SELECT * FROM assets WHERE id=?", (c["asset_id"],), one=True)
    if not asset:
        raise HTTPException(404, "Linked device not found")

    row = build_diagnostic_bundle(
        c,
        asset,
        include_backup=include_backup not in ("", "0", "false", "False"),
        include_live=include_live not in ("", "0", "false", "False"),
        username=u["username"],
    )
    if c.get("ticket_id"):
        ex(
            "INSERT INTO ticket_notes(ticket_id, ts, author, note) VALUES(?,?,?,?)",
            (
                c["ticket_id"],
                now(),
                u["username"],
                f"Attached diagnostic bundle #{row['id']} ({row['filename']}, {row['artifact_count']} files, SHA-256 {row['sha256'][:12]}…): {row['summary']}",
            ),
        )
    audit(u, f"vendor case {cid} pulled diagnostics bundle #{row['id']} asset={asset['id']} live={row['live_collected']} sha256={row['sha256'][:16]}")
    return go(f"/cases/{cid}", f"Diagnostic bundle {row['filename']} attached ({row['artifact_count']} files, secrets redacted).")


@router.get("/cases/{cid}/diagnostics/{did}")
def case_download_diagnostic(cid: int, did: int, u=Depends(user)):
    from . import tenancy as ten

    c = q("SELECT c.*, a.org_id aorg FROM vendor_cases c LEFT JOIN assets a ON a.id=c.asset_id WHERE c.id=?", (cid,), one=True)
    if not c:
        raise HTTPException(404, "Vendor case not found")
    if not u.get("is_platform_admin"):
        view = ten.view_orgs(u, 0)
        if view is not None and c["aorg"] not in view:
            raise HTTPException(404, "Vendor case not found")
    row = q("SELECT * FROM vendor_case_diag WHERE id=? AND case_id=?", (did, cid), one=True)
    if not row:
        raise HTTPException(404, "Diagnostic bundle not found")
    fp = Path(row["file_path"]).resolve()
    root = _diag_dir().resolve()
    if root not in fp.parents or not fp.is_file():
        raise HTTPException(404, "Diagnostic file missing")
    audit(u, f"vendor case {cid} downloaded diagnostic bundle #{did}")
    return FileResponse(
        path=str(fp),
        media_type="application/gzip",
        filename=row["filename"],
        headers={"X-Content-Type-Options": "nosniff"},
    )


# ── Pillar 125: Vendor Support Diagnostic Bundle & Integrity Hygiene ──────────

def audit_vendor_diag_bundle_hygiene(*, top_n: int = 25) -> dict:
    """Audit vendor_case_diag for bundles missing SHA-256 hashes, zero-byte empty bundles, and unattributed bundle creation."""
    from datetime import datetime, timezone
    now_iso = datetime.now(timezone.utc).isoformat()
    try:
        rows = [dict(r) for r in q("SELECT id, case_id, asset_id, vendor_kind, filename, sha256, size_bytes, created_by FROM vendor_case_diag ORDER BY id DESC LIMIT 500")]
    except Exception:
        rows = []
    no_sha = [r for r in rows if not (r.get("sha256") or "").strip()]
    empty = [r for r in rows if int(r.get("size_bytes") or 0) <= 0]
    unattributed = [r for r in rows if not (r.get("created_by") or "").strip()]
    findings = []
    for r in no_sha[:top_n]:
        findings.append({
            "severity": "high",
            "category": "vendor_diag_missing_sha256",
            "diag_id": r.get("id"),
            "detail": f"Vendor diagnostic bundle '{r.get('filename')}' (case #{r.get('case_id')}) has no SHA-256 custody hash.",
        })
    for r in empty[:top_n]:
        findings.append({
            "severity": "medium",
            "category": "vendor_diag_empty_bundle",
            "diag_id": r.get("id"),
            "detail": f"Vendor diagnostic bundle '{r.get('filename')}' (case #{r.get('case_id')}) is empty (size_bytes={r.get('size_bytes')}).",
        })
    for r in unattributed[:top_n]:
        findings.append({
            "severity": "low",
            "category": "vendor_diag_unattributed",
            "diag_id": r.get("id"),
            "detail": f"Vendor diagnostic bundle '{r.get('filename')}' has no created_by actor recorded.",
        })
    score = 100
    score -= min(45, len(no_sha) * 20)
    score -= min(30, len(empty) * 15)
    score -= min(25, len(unattributed) * 10)
    score = max(0, score)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.compliance.vendor_diag_bundle_hygiene.v1",
        "generated_at": now_iso,
        "score": score,
        "grade": grade,
        "summary": {
            "total_bundles": len(rows),
            "missing_sha256": len(no_sha),
            "empty_bundles": len(empty),
            "unattributed_bundles": len(unattributed),
        },
        "findings": findings[:top_n],
        "findings_count": len(findings),
    }


@router.get("/api/v1/compliance/vendor-diag-bundle-hygiene-audit")
def api_vendor_diag_bundle_hygiene_audit(request: Request, top_n: int = 25, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_vendor_diag_bundle_hygiene(top_n=max(1, min(int(top_n), 200)))
    if (format or "").lower() == "md":
        sm = data["summary"]
        lines = [
            f"# Vendor Support Diagnostic Bundle & Integrity Hygiene ({data['grade']} / {data['score']})",
            f"- Bundles: {sm['total_bundles']} | Missing SHA-256: {sm['missing_sha256']} | Empty: {sm['empty_bundles']} | Unattributed: {sm['unattributed_bundles']}",
        ]
        for f in data["findings"]:
            lines.append(f"- [{f['severity'].upper()}] {f['detail']}")
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")
    return JSONResponse(data)
