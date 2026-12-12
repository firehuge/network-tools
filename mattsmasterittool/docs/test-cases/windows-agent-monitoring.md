# Windows agent monitoring (Windows Server 2025)

**Proves:** the MMIT Windows agent installs on Windows Server with outbound HTTPS only (no inbound ports or WinRM from
MMIT), reports the accurate OS name and CPU / memory / disk / uptime every minute, and an agent that stops checking in
raises a plain-English "Agent stopped" alert that clears by itself when the agent comes back.

**Lab:** `lab-win-dc-01` (AD DS / AD CS domain controller) and `lab-win-ca-02` (standalone CA), both Windows Server 2025
Datacenter, PowerShell 5.1. MMIT 0.22.1, Windows agent 2.0.2. Run 2026-12-11.

## How it works

* An admin creates a one-time enrollment token (Monitoring → Agents → Add agent → Windows). It is valid for 2 hours and
  can be used once; only its hash is stored.
* The installer (`/agent/download/windows`) downloads the agent script and enrolls once. Then it registers the
  scheduled task **MMIT Agent**, which runs as SYSTEM every minute. The agent key lives in
  `C:\ProgramData\MMITAgent\agent.key`, and only SYSTEM and Administrators can read it.
* Each run posts to `/api/agent/ingest` over HTTPS: OS caption and build, CPU %, memory %, C: disk %, uptime, IP, serial
  and vendor. Nothing listens on the Windows host.

## Steps and results

| # | Action | Result |
|---|---|---|
| 1 | Check from each host that the MMIT server is reachable | HTTPS (443) reachable, app port not exposed |
| 2 | Run the installer via remote PowerShell with a one-time token, trusting the lab's self-signed certificate | **First attempt failed:** "no Runspace" (see bug below) |
| 3 | After the fix (agent 2.0.2), run the installer again | Both hosts enrolled; scheduled task Ready as SYSTEM; key folder limited to SYSTEM + Administrators |
| 4 | Check-ins | OS "Microsoft Windows Server 2025 Datacenter Evaluation 10.0.26100", CPU/mem/disk/uptime every minute, version 2.0.2, status up |
| 5 | Stop the agent on `lab-win-ca-02` (disable the **MMIT Agent** task only; no other service touched) | About 3.5 min later: **"Agent stopped: … has not checked in for 3+ min. The host may still be up"** (critical) |
| 6 | Re-enable and start the task | Next check-in: **DEVICE_RECOVERED** "is UP again via agent (down since …)", asset back to up |

## Bugs this drill found (fixed in 0.22.1)

* **"Trust self-signed certificate" failed when the installer or agent ran under remote PowerShell, an RMM tool or
  another non-interactive host.** The PowerShell scriptblock certificate callback has no runspace on the .NET network
  thread, so the run failed with "no Runspace". The agent, the installer and the FIM script now use a compiled
  certificate policy. They also allow TLS 1.3 when the OS supports it, falling back to TLS 1.2. Unit test:
  `tests/test_windows_agent_tls.py`.
* **A newly enrolled host had no organization for up to 30 seconds**, so non-admin staff couldn't see it straight away.
  It now joins the default organization the moment it enrolls.
* **The "Agent stopped" alert told Windows admins to check a Linux service.** It now names the **MMIT Agent**
  scheduled task on Windows, the launchd job on macOS and `systemctl status mmit-agent` on Linux.

## Uninstall

Run in an elevated PowerShell:
`Unregister-ScheduledTask -TaskName "MMIT Agent" -Confirm:$false; Remove-Item -Recurse -Force "$env:ProgramData\MMITAgent"`.
Then revoke the agent in MMIT (Monitoring → Agents → Revoke).


## Watched Windows services (0.24.0, agent 2.1.0)

**What it proves:** the agent reports the state of watched services on its normal outbound check-in. MMIT shows them on
the asset page and raises an alert when a watched service stops, then closes it when the service runs again.

* Always watched when installed: CertSvc, cloudflared, DNS, NTDS, W3SVC, WinRM. Operators add more names on the asset
  page (**Also watch**). MMIT sends the list back in the check-in reply, so nothing on the host listens for connections.
* The asset page lists services alphabetically with plain-English badges (Running, Stopped, or "Stopped (not set to
  start automatically)" for disabled or manual services, which never alert).

| Step | Host | Result |
|---|---|---|
| 1 | Upgrade the agent to 2.1.0 on `lab-win-dc-01` (download from the TEST server, swap the script, run the task) | Check-in shows version 2.1.0. The agent saved the server's watch list. CertSvc, cloudflared, DNS, NTDS, W3SVC and WinRM all reported Running |
| 2 | Add **Spooler** (Print Spooler, harmless in the lab) to the operator watch list for that asset | The next check-in reported Spooler Running |
| 3 | Stop Spooler (5:59 PM CT) | Next check-in: **SERVICE_STOPPED** (warning), "Windows service Print Spooler (Spooler) is STOPPED. On the server: Start-Service 'Spooler' ..." |
| 4 | Start Spooler (6:00 PM CT) | Next check-in: **SERVICE_RECOVERED**; the STOPPED alert was resolved automatically |
| 5 | Cleanup | Spooler watch entry and its service row removed; Spooler left Running. AD, DNS, CA, IIS, WinRM and cloudflared were not touched |

`lab-win-ca-02` is still on agent 2.0.2. Its admin credential file is no longer on the admin PC, so the upgrade waits for that credential.
Unit tests: `tests/test_update_install.py` (one alert per outage, no duplicates while still stopped, auto-resolve, disabled services ignored, invalid names ignored, alphabetical rows).
