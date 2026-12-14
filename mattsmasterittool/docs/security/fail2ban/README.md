# fail2ban for MMIT

MMIT writes one line per sign-in event to `auth.log` in its data directory (set `MMIT_AUTH_LOG` to move it, or to an empty value to log to
journald / `docker logs` only). The same lines always go to the service log (stderr).

```
2026-12-13T15:37:21-0600 mmit-auth: LOGIN_FAIL ip=203.0.113.9 user="admin" reason=bad_password
2026-12-13T15:37:22-0600 mmit-auth: LOCKOUT ip=203.0.113.9 user="admin" scope=pair seconds=60 strikes=1
```

Events: `ADMIN_IP_BLOCKED`, `LOCKOUT`, `LOGIN_FAIL`, `LOGIN_LOCKED`, `LOGIN_OK`, `LOGIN_PASSWORD_OK` (password accepted, MFA code still needed), `LOGOUT`, `MFA_FAIL`, `UNLOCK`.

1. Copy `filter.d/mmit-auth.conf` to `/etc/fail2ban/filter.d/` and `jail.d/mmit-auth.local` to `/etc/fail2ban/jail.d/`; fix `logpath`.
2. Check the filter against your real log: `fail2ban-regex /var/lib/mmit/auth.log mmit-auth`.
3. `systemctl reload fail2ban`; `fail2ban-client status mmit-auth`.

The address in the log is the one MMIT sees. Behind a reverse proxy that is the proxy unless uvicorn trusts it (see `../DEPLOYMENT-SECURITY.md`).
Never ban a proxy's own address: if every client shows as the proxy, fix that first.
