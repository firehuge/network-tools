# ServiceNow integration (beta): testing

Status: **ServiceNow: mocked; live pending.** Everything below ran against the local ServiceNow Table API mock (`tests/sn_mock.py`), built from ServiceNow's public REST Table API documentation. The opt-in live run against a free Personal Developer Instance (`tests/live_servicenow.py`) is written and was dry-run against the mock, but has not yet been run against a real instance. This page is updated, and the status changes to "live", when it passes.

No customer data, real secrets or instance names are stored here. Test records are tagged `[MMIT TEST]` and deleted afterwards.

| Area | How it was tested | Result |
|---|---|---|
| Alerts view and change page links | E2E: the incident number shows in /alerts for the owning customer only; the change page shows the change request number, state and approval | Mocked: pass |
| CMDB push (one way, dry run first) | Unit + E2E: push refused without a preview from the last 30 minutes; the preview sends nothing; create 2, then unchanged, then 1 update; never a duplicate (correlation_id); other customers' and demo assets excluded | Mocked: pass |
| Change requests | Unit + E2E: submitted MMIT changes filed with type, risk, window (UTC), backout / implementation / test plans; Draft changes, other customers' changes and changes filed before the switch was turned on are skipped; Send to ServiceNow on the change page; approval and state read back | Mocked: pass |
| Client resilience | Unit: retry with backoff on 429 (Retry-After honoured, capped at 30 s) and 500 / 502 / 503 / 504; gives up after 3 retries; no retry on other 4xx; read timeout retried; unreachable host; redirects not followed; a failing connection pauses 2, 4, 8 ... up to 60 minutes | Mocked: pass |
| Connection settings, RBAC, tenancy, CSRF | E2E: operator and other customer's tenant admin get 403 and write nothing; the platform scope is global-admin only; menu link only for tenant admins; every POST without a CSRF token refused; tenant admins limited to *.service-now.com hosts | Mocked: pass |
| Error codes | Unit: 400 (bad table), 401 (bad password; message never contains it), 403 (ACL read-only user, incident data policy), 404 (missing record) become clear messages | Mocked: pass |
| Incidents from urgent alerts | Unit + E2E: one incident per open alert condition; repeats inside the de-dup window summarised in one work note; a second open alert for the same condition attaches (work note); resolved (state 6, resolution code + notes) only when every linked alert has cleared, and never twice; a refused resolve is recorded and retried; create is idempotent on correlation_id after a lost link; non-urgent alerts, other customers' alerts and alerts raised before the switch was turned on are not sent; state read back | Mocked: pass |
| Live run against a Personal Developer Instance | `tests/live_servicenow.py` (client CRUD, real 401 / 404, incident open / work note / resolve, change request, CMDB push twice, full cleanup) | **Pending** (needs the instance password) |
| Migration | Unit: init and migrate run twice without error; columns only added when missing | Mocked: pass |
| OAuth client credentials | Unit: token from /oauth_token.do, Bearer calls, token refreshed once after a 401, bad secret refused | Mocked: pass (not live-tested) |
| Secrets | Unit + E2E: password Fernet-encrypted at rest; never rendered (blank keeps it); a new instance URL never reuses the old secret; Disconnect erases it; never in sn_log, links, audit or log lines | Mocked: pass |

## Running the live test

1. Create `/workspace/lab-secrets/servicenow-pdi.env` (outside the repo; never commit it) with:

       SN_INSTANCE=https://<instance>.service-now.com
       SN_USER=admin
       SN_PASSWORD=<instance admin password>

2. Wake the instance from the developer portal if it is hibernating.
3. Run `.venv/bin/python tests/live_servicenow.py`. It uses a throwaway data folder, prints PASS lines, deletes every record it made (also after a failure) and ends with `ALL SERVICENOW LIVE PASS`.
