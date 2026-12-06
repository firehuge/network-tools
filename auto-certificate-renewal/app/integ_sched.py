"""One call from the existing scheduler pass: central revocation check (when enabled and due), then due email reports.
Never raises, so a mail or network problem cannot stop renewals."""


def tick(svc) -> dict:
    out = {}
    try:
        from .revcheck import RevCheck
        rc = RevCheck(svc)
        if rc.due():
            out["revocation"] = rc.run("scheduler")["counts"]
    except Exception as e:
        print(f"ACR revocation check failed: {type(e).__name__}: {e}")
    try:
        from .certreport import Reports
        sent = Reports(svc).run_due()
        if sent:
            out["reports"] = [{"schedule": s["schedule"], "ok": s["ok"]} for s in sent]
    except Exception as e:
        print(f"ACR report schedules failed: {type(e).__name__}: {e}")
    return out
