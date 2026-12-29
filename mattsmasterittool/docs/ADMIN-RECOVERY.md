# Recover a lost administrator password

Use this command on the MMIT server when the only administrator has lost their password. The MMIT service can keep running. Replace `admin` with the username shown by the list command.

## Linux

Run these commands as `mmit`, the account that runs the service. The command runs only as the MMIT service account that owns the database. If you start it as root and the database belongs to another account, it refuses and prints the exact `sudo -u` command to use instead. This prevents root-owned database, WAL or SHM files.

```bash
sudo -u mmit -- /usr/bin/env -C /opt/mmit ITOPS_DB=/opt/mmit/data/itops.db /opt/mmit/.venv/bin/python -m app.admin_recover list
sudo -u mmit -- /usr/bin/env -C /opt/mmit ITOPS_DB=/opt/mmit/data/itops.db /opt/mmit/.venv/bin/python -m app.admin_recover reset --username admin
```

The optional hardened unit in `deploy/systemd/mmit.service` stores the database in `/var/lib/mmit`:

```bash
sudo -u mmit -- /usr/bin/env -C /opt/mmit ITOPS_DB=/var/lib/mmit/itops.db MMIT_AUTH_LOG=/var/log/mmit/auth.log /opt/mmit/.venv/bin/python -m app.admin_recover list
sudo -u mmit -- /usr/bin/env -C /opt/mmit ITOPS_DB=/var/lib/mmit/itops.db MMIT_AUTH_LOG=/var/log/mmit/auth.log /opt/mmit/.venv/bin/python -m app.admin_recover reset --username admin
```

To see the settings of an installed service, including a custom installation directory or a data directory chosen with `install/hardened-install.sh --data-dir`, run:

```bash
sudo systemctl show mmit -p User -p WorkingDirectory -p Environment
```

The standard data directory is `/opt/mmit/data`. MMIT derives it from the folder containing `ITOPS_DB`. The vault keys (`keyring.json`, and `secrets.key` on older installs) are in that directory, unless the service sets `MMIT_KEY_DIR`.

## Windows

MMIT runs as the scheduled task **MMIT Web**, under `NT AUTHORITY\LocalService`. That account has no interactive sign-in, so open **PowerShell as administrator** and run:

```powershell
Set-Location C:\MMIT
$env:ITOPS_DB = "C:\MMIT\data\itops.db"
& C:\MMIT\.venv\Scripts\python.exe -m app.admin_recover list
& C:\MMIT\.venv\Scripts\python.exe -m app.admin_recover reset --username admin
Remove-Item Env:\ITOPS_DB
```

Only a Windows administrator or the MMIT service account that owns the database can run the command.

For a custom installation, replace `C:\MMIT` and check `run-mmit.cmd` for the value of `ITOPS_DB`. The data directory is `C:\MMIT\data`, and the vault keys are there unless `MMIT_KEY_DIR` is set. Files created in the data directory inherit the permissions set by the installer, which allow LocalService to use them.

## Options

| Option | Effect |
| --- | --- |
| (none) | Asks you to type the username, then asks twice for a hidden password. |
| `--generate` | Generates a strong temporary password and prints it once. |
| `--password-stdin` | Reads one password from standard input, for scripts. Use it with `--yes`. Cannot be combined with `--generate`. |
| `--clear-mfa` | Also removes this account's authenticator app, recovery codes and security keys. |
| `--enable` | Also re-enables the account if it is disabled. |
| `--yes` | Skips the confirmation prompt, for scripts. Combine it with `--generate` or `--password-stdin`. |

## Using the command in a script

Use `--generate --yes`, or pipe one line to `--password-stdin --yes` from your secret manager. The command removes the final line ending and keeps any spaces in the password. Do not put a password on the command line or in an environment variable. On Linux:

```bash
your-secret-manager-command | sudo -u mmit -- /usr/bin/env -C /opt/mmit ITOPS_DB=/opt/mmit/data/itops.db /opt/mmit/.venv/bin/python -m app.admin_recover reset --username admin --password-stdin --yes
```

## What the reset does

- Works only for an existing local administrator. It never creates an account or changes a role.
- Refuses accounts that sign in through single sign-on, a directory, or a certificate. Reset those accounts with the identity provider.
- Applies the current password policy and password history. The administrator must choose a new password at the next sign-in.
- Clears lockouts for that account. Lockouts that apply to a whole network address remain in place.
- Signs the account out of every existing session and cancels its unused password-reset links.
- In the same transaction as signing out sessions, revokes the account's API tokens and OAuth API clients, including tokens issued to those clients. It also revokes that account's MCP tokens and unused agent-enrollment tokens, and disables inbound webhooks the account created. Before asking for confirmation, the command prints how many credentials it will revoke, and the audit log records the count, never the token values. **Integrations that used those tokens will need new ones.** Credentials created by other administrators, global integration settings and already enrolled agents are not changed.
- Keeps MFA unless you add `--clear-mfa`.
- Records each change in the audit log as `local-recovery`, together with the operating system user. If the audit entry cannot be saved, nothing changes. Other administrators see an alert in MMIT.
- Uses only the local database named by `ITOPS_DB`. It does not create a database, upgrade its schema, or open a web or network connection. It waits up to 30 seconds if the service is writing to the database.
- Does not need the vault key to change a password. If the database is encrypted with SQLCipher, set the same `MMIT_DB_ENGINE` and database key settings as the service.

Run the command with `--help` to see its exit codes.

## Security

Anyone who can run this command can already read or change the MMIT database and its files. The command does not give that person new access; it provides a controlled, audited way to recover an administrator account. Limit which operating system accounts can write to the MMIT data directory, and keep a second administrator account in case you need it.
