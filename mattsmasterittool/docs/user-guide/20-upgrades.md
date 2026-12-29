# Upgrades

Upgrade a server from a verified release. Verify the download first; see *Signed-release verification*. MMIT accepts a release only if it is signed with the pinned MMIT release key, and it never installs an older version by accident.

## Before you upgrade

1. Read the release notes for the target version.
2. Check free disk space. The upgrade script wants about three times the database size plus about 500 MB.
3. Take a backup in **Admin > System > Backup and restore**, and export the key escrow from the **Crypto & keys** page.
4. Plan a short maintenance window. The server upgrade stops the MMIT service briefly.
5. If you run a warm standby, upgrade the standby first, or both servers together.

## Security fix for client certificate sign-in

This release fixes a security problem in client certificate sign-in at `/auth/mtls/login` that could let someone sign in as another user.
Sites are affected if client certificate sign-in at `/auth/mtls/login` is turned on and `MMIT_TRUSTED_PROXY_CIDRS` is set,
whichever of the previously shipped web server configurations they use.
Those sites should **upgrade right away and replace their web server configuration**.
Client certificate sign-in at `/auth/mtls/login` will stop working until the web server configuration is replaced.
The separate CAC/PIV sign-in endpoint `/sso/cac` already required the proxy key and did not have this problem.

**Before upgrading, confirm that an administrator can sign in with a password.**

1. Sign in with an administrator password to confirm that password sign-in works.
2. Upgrade MMIT and replace the active web server configuration with the matching file from this release:
   `install/server/nginx-mmit.conf`, `install/server/nginx-mmit-hardened.conf.template`,
   `install/container/nginx.conf.template`, `deploy/nginx/mmit-tls13.conf` or `deploy/caddy/Caddyfile`.
   Reapply any site-specific settings.
3. Set `MMIT_TRUSTED_PROXY_CIDRS` in the MMIT service environment to the address of the reverse proxy itself,
   not the addresses of users. Use `127.0.0.1/32` for a proxy on the same host. In the bundled Compose setup,
   use the nginx container's address with `/32`; read it with `docker compose exec nginx hostname -i` in
   `install/container`. If you previously restricted certificate sign-in to user networks through this setting,
   enforce that restriction in the web server or firewall instead.
4. Make sure the proxy sends the existing key stored in MMIT's data directory as `cac_proxy_key`:
   - The server installer creates `/etc/nginx/mmit-proxy-key.conf`. Keep this file and check that its value matches `cac_proxy_key`.
   - The container nginx entrypoint creates this file automatically. Recreate both containers.
   - For `deploy/nginx/mmit-tls13.conf`, create `/etc/nginx/mmit-proxy-key.conf`, readable only by root and the
     nginx master process, containing `proxy_set_header X-MMIT-Proxy-Key "<key>";`, and enable the client CA settings.
   - For Caddy, enable the commented `client_auth` settings with `verify_if_given` or `require_and_verify`,
     and start Caddy with `MMIT_CADDY_CLIENT_CERT_AUTH=yes` and `MMIT_PROXY_KEY` set to the existing key.
   - A custom proxy must send the key in `X-MMIT-Proxy-Key` and replace every incoming `X-SSL-Client-Verify`,
     `X-SSL-Client-S-DN`, `X-SSL-Client-Cert` and `X-SSL-Client-SAN-UPN` header.
5. Test and reload the web server (`nginx -t` and reload, or `caddy validate` and reload), restart MMIT,
   and test certificate sign-in.

The shipped web server configurations clear `X-SSL-Client-SAN-UPN` and send the verified certificate itself.
MMIT reads the UPN from that certificate, so existing UPN mappings continue to work.

This release also enforces CSRF checks on POST, PUT, PATCH and DELETE requests received through the web server.
This applies to every installation, whether or not client certificate sign-in is turned on.
Browser pages shipped with MMIT send the required token.

Custom integrations that send state-changing requests through the web server without a credential of their own now receive
**403 CSRF validation failed** unless they send a CSRF token. Use an API token in `Authorization: Bearer <token>` for machine
integrations (create a personal access token on **API keys**). If a custom script must keep using a signed-in browser session,
first send a GET request in that session, read the `csrf_token` cookie issued with it, and send that value in the
`X-CSRF-Token` header on every state-changing request with the same session cookies. Form submissions can instead include the
same value in a `csrf_token` form field. Sending `X-MMIT-Proxy-Key` does not replace the CSRF token.
Bundled agents, the SAML response endpoint `/sso/saml/acs`, and existing integrations that send their own bearer token or
webhook or agent credential to their dedicated endpoints need no change.

## Updated web server upload limits

To allow larger backups, content bundles, firmware and multiple attachments through an existing installation, replace the active web server configuration
with the version from this release and reapply site-specific settings. Test and reload the web server.
For the bundled Compose setup, use the new checkout, rebuild and recreate the containers. Other routes keep the previous limit.
See *Upload limits* in `docs/security/DEPLOYMENT-SECURITY.md`.

## Upgrade with Check for updates

1. Sign in as a platform admin.
2. Click **Check for updates** in the footer, or open **About**. MMIT checks only when you click.
3. Tick **Include pre-releases** if you want beta releases.
4. Click **Download and verify**. MMIT saves the source archive only if `SHA256SUMS` has a valid Ed25519 signature from the built-in release key and the archive matches its checksum. A mismatch is refused and deleted.
5. Run the upgrade commands the page shows, from the unpacked folder.

On an offline server the check cannot reach the release site. Copy the release files over and upgrade by hand.

## Upgrade by hand

These steps are for a Linux server install in `/opt/mmit` with the `mmit` service.

1. Verify the release, then unpack it and change into the unpacked folder.
2. Stop MMIT and copy the whole data directory, including the database and its WAL and SHM files:

```bash
sudo systemctl stop mmit
sudo tar -C /opt/mmit -czf /var/backups/mmit-data-before-upgrade.tar.gz data
sudo systemctl start mmit
```

3. Run the upgrade script from the unpacked release:

```bash
sudo MMIT_ACCEPT_LICENSE=yes bash install/server/upgrade.sh
```

The script:

1. Checks that the app, data directory and database exist, runs `PRAGMA integrity_check`, checks free disk space, and asks for license acceptance.
2. Saves a consistent database snapshot and a copy of the app code, without `data` and `.venv`, under `data/backups/upgrade/`.
3. Stops the service and syncs `app/`, `agent/`, `ansible/`, `docs/` and `install/` from the release. The data directory and the virtual environment are not replaced.
4. Updates the Python packages in the virtual environment, unless `MMIT_UPGRADE_SKIP_PIP=1` is set. An offline server needs those packages available locally.
5. Starts the service, waits until `/login` returns 200, and checks the database again.
6. If any step fails after the backup, restores the saved code and database, restarts MMIT, and exits with an error.

The script refuses to install an older version unless a root admin sets `MMIT_ALLOW_DOWNGRADE=yes` for a deliberate rollback.

For a container install, run `sudo MMIT_ACCEPT_LICENSE=yes bash upgrade.sh` in `install/container`. It backs up the database, keeps the previous image, rebuilds, checks the login page, and rolls back if the check fails.

The Compose container install now uses a fixed private network and trusts forwarded addresses only from its nginx container. `upgrade.sh` recreates an existing network automatically and keeps the data volumes. If you upgrade by hand, run `docker compose build mmit`, `docker compose down` (without `-v`), and `docker compose up -d` in `install/container`. See `install/container/README.md` if the subnet overlaps another network or your proxy runs in a separate container.

## Verify the upgrade

1. Check that the login page answers:

```bash
curl -s -o /dev/null -w '%{http_code}\n' LOOPBACK:8080/login
```

Use plain HTTP, not HTTPS, for this local check. Replace `LOOPBACK` with the loopback address of the server, and use the port of your install if it is not 8080. The result should be `200`.

2. Check the database:

```bash
sudo sqlite3 /opt/mmit/data/itops.db "PRAGMA quick_check;"
```

The result should be `ok`.

3. Sign in, open **About**, and confirm the version.
4. Open **Admin > System > Diagnostics** and review the health checks.

## Roll back

If the upgrade script failed, it already rolled back. Check `data/backups/upgrade/` for the saved snapshot.

To go back by hand after a successful upgrade:

1. Stop MMIT: `sudo systemctl stop mmit`.
2. Restore the app code from the pre-upgrade copy in `data/backups/upgrade/<stamp>/app.tar.gz`, or reinstall the previous verified release without touching `data`.
3. Restore the database from the pre-upgrade snapshot, or from the data directory archive you made before the upgrade. If you restore the archive, restore the whole `data` directory so the WAL and SHM files match.
4. Start MMIT: `sudo systemctl start mmit`.
5. Check that `/login` returns 200 and `PRAGMA quick_check` returns `ok`.

Schema changes are additive, but an older version may not understand data written by a newer one. Always restore the database backup that matches the version you roll back to. After a key rotation, or after passwords were converted to PBKDF2 on a FIPS host, do not roll back past that release without reading the upgrade notes.
