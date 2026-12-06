"""Push one certificate per encryption level to a set of devices and report a pass/fail matrix.

For lab and acceptance testing: `acr level-test --issuer I --device D1 --device D2 --levels all --binding JSON [--live]`.
Each level gets its own certificate record (lvtest-<level>-<cn>), issued by the chosen issuer and deployed with the
normal deploy path (preflight, level gate, install, bind, commit, read-back, rollback on failure). Levels a device is
known not to take are refused before anything changes, with the reason; use binding force_level to try them anyway.
The last level in the list stays bound, so put the one you want to keep last.
"""
import json

from . import levels


def level_test(svc, issuer: str, devices: list[str], level_ids: list[str], cn: str, sans: list[str],
               binding: dict, live: bool, actor="cli", log=print) -> dict:
    ids = list(levels.LEVELS) if level_ids in (["all"], ["*"]) else level_ids
    for i in ids:
        levels.get(i)
    rows = []
    for lid in ids:
        name = f"lvtest-{lid}-{cn}".replace("*", "wild")[:60]
        row = {"level": lid, "label": levels.get(lid).label, "issue": None, "devices": {}}
        c = svc.db.q("SELECT id FROM certificates WHERE name=?", (name,), one=True)
        try:
            if not c:
                exc = "level-test baseline" if levels.get(lid).policy == "exception" else None
                svc.add_cert(name, issuer, cn, sans, lid, "", None, actor, key_exception=exc)
            vid = svc.issue(name, actor=actor)
            row["issue"] = {"ok": bool(vid), "version": vid}
        except Exception as e:
            row["issue"] = {"ok": False, "error": f"{type(e).__name__}: {e}"[:300]}
            for d in devices:
                row["devices"][d] = {"status": "skipped", "reason": "issuance failed"}
            rows.append(row); log(json.dumps(row)); continue
        cid = svc._cert(name)["id"]
        for d in devices:
            did = svc._device(d)["id"]
            t = svc.db.q("SELECT id FROM targets WHERE cert_id=? AND device_id=?", (cid, did), one=True)
            tid = t["id"] if t else svc.add_target(name, d, binding, dry_run=not live, actor=actor)
            if t:
                svc.db.ex("UPDATE targets SET binding=?, dry_run=? WHERE id=?", (json.dumps(binding), int(not live), tid))
            r = svc.deploy(tid, dry_run=not live, actor=actor)
            gate = next((s for s in r.get("steps", []) if f"level {lid} " in s), "")
            row["devices"][d] = {"status": r["status"], "reason": (r.get("error") or gate.split(": ", 2)[-1] if gate else "")[:300],
                                 "target": tid}
        rows.append(row)
        log(json.dumps(row))
    return {"live": live, "levels": ids, "devices": devices, "rows": rows}


def render(result: dict) -> str:
    devs = result["devices"]
    w = max(len(d) for d in devs) if devs else 8
    out = [f"{'level':16} {'issue':6} " + " ".join(f"{d:{max(w, 10)}}" for d in devs)]
    for r in result["rows"]:
        iss = "ok" if r["issue"] and r["issue"].get("ok") else "FAIL"
        cells = []
        for d in devs:
            st = r["devices"].get(d, {}).get("status", "-")
            cells.append(f"{ {'ok': 'PASS', 'failed': 'FAIL', 'dry-run': 'plan', 'skipped': 'skip'}.get(st, st):{max(w, 10)}}")
        out.append(f"{r['level']:16} {iss:6} " + " ".join(cells))
    out.append("")
    for r in result["rows"]:
        for d, v in r["devices"].items():
            if v.get("status") != "ok" and v.get("reason"):
                out.append(f"  {r['level']} on {d}: {v['reason']}")
        if r["issue"] and not r["issue"].get("ok") and r["issue"].get("error"):
            out.append(f"  {r['level']} issuance: {r['issue']['error']}")
    return "\n".join(out)
