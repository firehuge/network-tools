# Click-only agent self-update (0.34.0)

Live drill on the lab TEST server (MMIT 0.34.0). Lab labels are generic. This file has no addresses, hostnames, hashes of lab files, secrets or customer data.

## Setup
- 5 enrolled agents before the drill: an Ubuntu 24.04 host (Linux agent 2.2.0), a Fedora 45 host (Linux agent 2.2.0), a Windows Server 2025 host (Windows agent 2.3.0), and two older agents (Linux 2.0.0 and Windows 2.0.2). The older agents were left alone on purpose.
- The three test hosts were moved to agent 2.4.0 by re-running the installer once (enrolled key kept). On the two Linux hosts the unit now shows User=mmit-agent, ProtectSystem=strict, NoNewPrivileges=yes and ReadWritePaths=/etc/mmit-agent /opt/mmit-agent. /opt/mmit-agent is owned by mmit-agent and the agent process runs as mmit-agent. The patch helper is not installed, because patching opt-in is off.
- Self-update drill setup: on the Ubuntu host and the Windows host, the installed 2.4.0 script's version line was changed to 2.3.9. This simulates an agent that can self-update but is behind. Both then showed **Update available (→ 2.4.0)** with "remote update ready".

## Steps and results
| Step | Expected | Result |
|---|---|---|
| Signed out: /monitoring/agents | 303 to /login | PASS |
| Script endpoint without an agent key | 401 | PASS (py and windows manifest) |
| Non-admin: Update agent / Update all outdated | 403, no buttons shown | PASS (unit test) |
| Admin POST without CSRF token | refused, no job | PASS (unit test) |
| Older agents (Linux 2.0.0, Windows 2.0.2) | still check in; badge "Update available (→ 2.4.0)" + "Re-run installer once to enable 1-click remote updates"; no button | PASS (both check in every minute; state reinstall) |
| Queue Update agent for the Ubuntu and Windows hosts | two agent_update jobs, audit rows | PASS: 2 jobs, 2 audit rows |
| Ubuntu agent pulls the job (outbound 443) | SHA-256 verified, .bak-2.3.9 kept, os.replace, Done exit 0, service restarts | PASS: sent and Done 32 s after queueing. systemd restarted the agent 10 s later (NRestarts=1) and it checked in as 2.4.0. The script hash matches the server's |
| Windows agent pulls the job | Get-FileHash verified, ParseInput OK, File.Replace with .bak-2.3.9, Done exit 0 | PASS: sent and Done 45 s after queueing. A later scheduled run checked in as 2.4.0 |
| Badges after the drill | 3 current, 2 re-run installer once | PASS |
| Tampered download / hash mismatch / syntax error / wrong version | refused, original script untouched, no temp file left | PASS (unit test with the real 2.4.0 agent code) |
| Schedules | all OFF; nothing queues agent_update automatically | PASS: certificate schedule off, 0 scan schedules, 0 automatic patch groups, no Master CMDB Sync schedule, 0 export destinations; check-ins and scheduler ticks never queue agent_update |

## Notes
- Jobs were queued by calling the same /monitoring/agents handler in-process as a drill admin, because the drill had no browser session. The HTTP CSRF and RBAC layer is covered by tests/test_agent_update.py.
- Agents older than 2.4.0 have no self-update handler. Re-running the installer once enables 1-click updates from then on.
