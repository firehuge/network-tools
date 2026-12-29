
## Legal notice (freeware / AS IS) — DRAFT

MMIT is freeware, provided AS IS with no warranty. Use at your own risk. The notice in
`install/LEGAL_NOTICE.txt` covers Matt (the developer), contributors, and third-party
tools/services used to build, host, or distribute MMIT (including GitHub and AI assistants
such as Grok). **Draft — pending attorney review.**

Before the container starts you must accept:

```bash
export MMIT_ACCEPT_LICENSE=yes
docker compose up -d
```

Without `MMIT_ACCEPT_LICENSE=yes` (and without a prior `/data/license_accepted.txt` for the
same notice version), the entrypoint exits cleanly and does not start the app. Acceptance
time and notice version are recorded in `/data/license_accepted.txt`.




**Finance tenant unlock (PR #12).** `/finance` is tenant-usable: contracts and budgets carry org_id; aggregates use scoped cloud costs and assets; unassigned circuits (no asset) are omitted from tenant Network totals. `/sam` redirects to `/licenses`.

**Customer setup (PR #13):** `/setup/customer` and `/setup/assign` are global-admin only. Legacy NULL-org rows stay unassigned until an admin dry-runs and confirms; nothing is auto-mapped on install.

**POA&M tracker:** `/poam` is tenant-scoped. Bundled DoW template at `app/p4/data/poam_template.xlsx`. No sample POA&M rows are created on install.

**STIG review carry-forward (PR #15):** Additive schema (`fw_controls.check_digest`, `stig_reviews`) created on first use — no manual migrate. Reviews carry forward across STIG revisions when Rule Version and check-content digest match (STIG Manager-style Python reimplementation). CKL/CKLB import also writes modern checklist/reviews; tenants must pre-create assets (no auto-create of foreign hosts).
**FortiGate retrieve (PR #16):** API 403 surfaces access-profile / Trusted Hosts guidance only (MMIT never changes the firewall). Analyzer resolves VIP/SSL-VPN/geography address objects; version falls back when config header is blank.
**POA&M reopen + closed-drift retention (PR #17):** Completed POA&M items can be reopened with history. Config retention protects closed-drift-referenced versions by default (`cfg_targets.protect_closed_drift`, default 1); additive column on migrate.
**Vendor lifecycle (PR #18):** Additive tables `asset_lifecycle` / `lifecycle_previews` / `lifecycle_flags` / `lifecycle_settings`. Curated hardware JSON at `app/p4/data/lifecycle_hw.json`. Cisco EoX off by default; never mint credentials. Lookups preview before accept.

**Guided UX polish (PR #19):** Template-only empty-state recovery cards on main list pages; no schema change.


Lifecycle: curated multi-vendor EOL tables ship under `app/p4/data/lifecycle_hw.json`; use asset **Look up lifecycle** or bulk select on CMDB. Preview/accept only — never auto-overwrite. Cisco EoX stays off until you add your own API credentials.

**Nightly vulnerability scan opt-in (PR #53):** The builtin daily vuln policy is seeded disabled (`next_run` empty). Existing installs run a one-time settings-flagged migration that disables that policy only when it is still `builtin=1`, `who=system`, and schedule daily. Weekly discovery (Sunday 02:00) and weekly compliance+certs (Saturday 03:00) are unchanged. Enable the nightly scan from **Scans** if you want it. Applies to both `install/server` and `install/container` paths.

## Quick single-container install (Docker or Podman, any port)

```bash
bash install/container/install-container.sh --accept-license --port 18080      # http://127.0.0.1:18080/
bash install/container/install-container.sh --uninstall --purge-data           # remove container, image and volume
```

Runs as the non-root user `mmit` (uid 999) inside the container; data lives in the `<name>-data` volume at `/data`; `MMIT_PORT` sets the in-container port; the image has a HEALTHCHECK (Podman keeps it because the script builds with `--format docker`).

## Client addresses behind a reverse proxy

Both application images accept `X-Forwarded-For` and `X-Forwarded-Proto` only from the addresses in
`MMIT_FORWARDED_ALLOW_IPS`. The image default is `127.0.0.1`. The value is a comma-separated list of IP addresses
or CIDR ranges. Prefer individual addresses; CIDR ranges need uvicorn 0.31 or newer.
`MMIT_FORWARDED_TRUSTED_CIDRS` is accepted as an equivalent name; set only one of the two.
This setting does not change `MMIT_TRUSTED_PROXY_CIDRS`, which controls client-certificate sign-in.

The proxy must overwrite `X-Forwarded-For` with the address it received the request from, as the shipped nginx
configurations do.

| Layout | What to set |
|---|---|
| `install/container/docker-compose.yml` | Nothing. The app trusts only the bundled nginx at its fixed address, `10.231.240.2`, on the private subnet `10.231.240.0/28`. |
| No proxy (single container) | Leave the default, `127.0.0.1`. |
| Proxy in the same network namespace as the app | Leave the default, `127.0.0.1`, and have the proxy connect to `127.0.0.1`. |
| nginx or another proxy in its own container | Create a user-defined network with a fixed subnet, give the proxy a fixed address, and set `MMIT_FORWARDED_ALLOW_IPS` on the app to that single address. |
| nginx or Caddy on the Docker host, using the published loopback port | Set `MMIT_FORWARDED_ALLOW_IPS` to the source address the app sees for that connection. It is often the bridge gateway, but depends on the container runtime. Read it from the app's access log while the default is still in place. Trusting the gateway trusts every connection that arrives from that address, so keep the published port on host loopback, or preferably run the proxy in its own container. |

For a proxy in its own container, for example:

```bash
docker network create --subnet 10.231.241.0/28 mmit-proxy
MMIT_FORWARDED_ALLOW_IPS=10.231.241.2 bash install/container/install-container.sh --accept-license
docker network connect --ip 10.231.241.3 mmit-proxy mmit
# Start the proxy on the same network with: --network mmit-proxy --ip 10.231.241.2
# The proxy connects to 10.231.241.3:8080.
```

For `deploy/container/compose.hardened.yml`, which does not bundle nginx, put
`MMIT_FORWARDED_ALLOW_IPS=10.231.241.2` in `deploy/container/.env`. Add a Compose override file
`deploy/container/compose.proxy.yml` that attaches the app to the network shared with your proxy:

```yaml
services:
  mmit:
    networks:
      default: {}
      proxy:
        ipv4_address: 10.231.241.3
networks:
  proxy:
    external: true
    name: mmit-proxy
```

```bash
docker compose -f deploy/container/compose.hardened.yml -f deploy/container/compose.proxy.yml up -d
```

`MMIT_FORWARDED_ALLOW_IPS=*` trusts every peer. Use it only if you fully control every possible connection to the
application port; the container prints a warning at startup. Other ways of trusting every peer, and invalid values,
stop the container from starting.

### Changing the Compose subnet

If `10.231.240.0/28` overlaps a network on your host or another Docker network, set all three values in
`install/container/.env`:

```dotenv
MMIT_CONTAINER_SUBNET=10.231.240.16/28
MMIT_NGINX_IP=10.231.240.18
MMIT_APP_IP=10.231.240.19
```

Choose addresses inside the subnet other than the network address, the broadcast address and the gateway
(normally the first usable address). If you set `MMIT_TRUSTED_PROXY_CIDRS` to the nginx address, change it too.

### Upgrading an existing container install

Docker cannot change the subnet of an existing network. Older Docker Compose versions keep the existing
`mmit_default` network, and starting nginx with the new fixed address then fails. Newer versions may recreate the
network themselves, but not if the old network has no stored configuration hash.

`install/container/upgrade.sh` checks for overlapping networks before it stops anything. After building the new
image, it recreates the network if needed with `docker compose down`, without deleting volumes.

To upgrade manually, in `install/container`:

```bash
docker compose build mmit
docker compose down
docker compose up -d
```

Do **not** use `docker compose down -v`: that deletes the data and certificate volumes. There is a short outage
while the containers are recreated.

A single-container install needs no change if users connect to it directly. If it sits behind a reverse proxy,
set `MMIT_FORWARDED_ALLOW_IPS` as described above when you reinstall it; otherwise every user appears to come from
the proxy.

## Podman and SELinux

Install Podman and a Compose provider, such as `podman-compose`. Use the same user for starting and upgrading
the containers. On rootful Podman, from `install/container`:

```bash
sudo podman compose up -d --build
sudo MMIT_ACCEPT_LICENSE=yes bash upgrade.sh
```

`upgrade.sh` uses `docker` when it is installed (including the `podman-docker` package or a `docker` shim) and
otherwise uses `podman`. `podman compose` requires docker-compose or podman-compose. If both providers are
installed, add `PODMAN_COMPOSE_PROVIDER=/usr/bin/podman-compose` after `sudo` to select podman-compose.

The bundled Compose file gives host mounts the shared SELinux label `z`. Configuration files use `ro,z`.
The certificate directory uses `z` and stays writable because nginx generates a certificate there if none exists.
Docker ignores these labels when SELinux is not enabled. Because `z` changes the label of the host files,
set `MMIT_CERT_DIR` only to a dedicated certificate directory when using a host path.
`install-container.sh` and `deploy/container/compose.hardened.yml` use named volumes, which Podman labels itself.
If you replace a named volume with a host directory, add `:z`, or `:ro,z` for a read-only mount, and make sure
the container user has normal file permissions for that directory. Do not add `z` to the runtime socket mounted
by `install/container/docker-compose.node.yml`.

If Podman cannot resolve the short names of the upgrade script's helper images, pull them beforehand:

```bash
sudo podman pull docker.io/library/alpine:3.20
sudo podman pull docker.io/nouchka/sqlite3
```
