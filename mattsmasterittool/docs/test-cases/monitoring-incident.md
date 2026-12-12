# Monitoring: outage → incident → change → fix → recovery → closeout

Run 2026-12-11, 3:17–3:33 PM CT (21:17–21:33 UTC). MMIT 0.21.2 with the ops-loop update (alerts carry the asset,
recovery is detected and resolves the alert).

## Setup
`lab-fedora-01` (Fedora 45, MMIT agent 2.0.1). Simulated outage: the MMIT agent service was stopped on the host.

## Steps and results
| Time (UTC) | What happened | Record |
|---|---|---|
| 21:17 | Agent service stopped on lab-fedora-01 | — |
| 21:22:23 | MMIT marks the host down after 5 min without a check-in | Alert #4204 DEVICE_DOWN critical, asset linked |
| 21:25 | Engineer clicks *Open incident* on the alert | Incident ticket #9 (P1), alert #4204 now shows ticket #9 |
| 21:25 | Engineer assigns it to self, In Progress, triage note | Ticket #9 In Progress |
| 21:25:11 | Change raised: restart the agent (Low risk) | Change #6, Pending Approval |
| 21:25:15 | Peer review (Server) e-signed by the team lead (Low risk = one step) | Change #6 Approved → Scheduled → In Progress |
| 21:32:06 | Fix on the host: `systemctl start mmit-agent` → active | — |
| 21:32:07 | Agent checks in; MMIT records recovery | Alert #4208 DEVICE_RECOVERED; alert #4204 resolved 21:32:07; note added to ticket #9 |
| 21:32:54 | Change closed with evidence | Change #6 Completed / Successful |
| 21:32:55 | Incident resolved with root cause, then closed | Ticket #9 Resolved → Closed |

## Notes
- Detection time is the agent timeout (5 min) plus up to one 60 s sweep; the alert says *via agent-timeout*, so
  a reader can tell an agent outage from a host outage only from that wording.
- The recovery alert is not itself linked to the incident ticket (the incident gets a note instead).
