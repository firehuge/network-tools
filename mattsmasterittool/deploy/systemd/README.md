# Hardened systemd unit for MMIT

This directory holds an optional hardened unit, deploy/systemd/mmit.service. The installer still installs install/server/mmit.service. Switching is a manual step, and it is reversible by copying the stock unit back.

## What this unit changes

- Runs as the dedicated mmit user and group, with UMask=0077.
- Listens only on 127.0.0.1:8080, the same as the stock unit, behind the TLS reverse proxy.
- Keeps the application code in /opt/mmit, which ProtectSystem=strict mounts read-only.
- Stores the database at /var/lib/mmit/itops.db (ITOPS_DB) and the sign-in log at /var/log/mmit/auth.log (MMIT_AUTH_LOG). Those two directories are the only ReadWritePaths.
- Turns on NoNewPrivileges=yes and clears CapabilityBoundingSet and AmbientCapabilities.

## Trade-offs

- The stock unit sets NoNewPrivileges=false so a capability-enabled /opt/mmit/bin/nmap can open raw sockets. This hardened unit turns NoNewPrivileges on and drops every capability, so those nmap scans will not work. Keep the stock unit if you need them.
- PrivateUsers=yes puts the service in its own user namespace. If a host or container runtime cannot create user namespaces, set PrivateUsers=no in a drop-in. Everything else in the unit stays in force.
- ProcSubset=all is intentional. ProcSubset=pid hides /proc/mounts. The encryption-at-rest check reads /proc/mounts and /sys/block (including device-mapper slaves) to see whether the data directory sits on an encrypted volume. Hiding /proc/mounts would make that check report the wrong answer. ProtectProc=invisible still hides other users' processes.

## Install on Rocky 9 / RHEL 9

    sudo useradd --system --home-dir /var/lib/mmit --shell /sbin/nologin mmit || true
    sudo install -d -o mmit -g mmit -m 0700 /var/lib/mmit /var/log/mmit
    # Move existing data only while the service is stopped, and keep a backup of /opt/mmit/data first.
    sudo systemctl stop mmit
    sudo cp -a /opt/mmit/data/. /var/lib/mmit/
    sudo chown -R mmit:mmit /var/lib/mmit
    sudo install -m 0644 deploy/systemd/mmit.service /etc/systemd/system/mmit.service
    sudo systemctl daemon-reload
    sudo systemctl start mmit

## FIPS

On Rocky 9 / RHEL 9, FIPS mode is a host setting. Enable it, reboot, and confirm it is on:

    sudo fips-mode-setup --enable
    sudo reboot
    fips-mode-setup --check
    cat /proc/sys/crypto/fips_enabled   # expect 1

Point nginx at the FIPS TLS profile (install/tls/fips.conf, or deploy/nginx/mmit-tls13.conf). The unit itself does not change cryptographic algorithms; Python and OpenSSL follow the host FIPS policy.

## SELinux

Label the state and log directories, then restore labels. Do not disable SELinux.

    sudo semanage fcontext -a -t var_lib_t '/var/lib/mmit(/.*)?'
    sudo semanage fcontext -a -t var_log_t '/var/log/mmit(/.*)?'
    sudo restorecon -Rv /var/lib/mmit /var/log/mmit
    sudo restorecon -v /etc/systemd/system/mmit.service

If nginx must reach the app on port 8080 and a denial appears in ausearch -m avc, allow that connection rather than turning SELinux off:

    sudo setsebool -P httpd_can_network_connect 1

## Verify without disrupting the running service

These commands only read the unit and its security exposure. They do not start, stop, or reload MMIT.

    systemd-analyze verify /etc/systemd/system/mmit.service
    systemd-analyze security mmit.service

To score the file before it is installed:

    systemd-analyze security ./deploy/systemd/mmit.service

Expect a low exposure score. Confirm the output lists NoNewPrivileges, ProtectSystem=strict, an empty capability set, and PrivateUsers. Then confirm the app still answers on loopback:

    curl -fsS -o /dev/null http://127.0.0.1:8080/login
    curl -fsS http://127.0.0.1:8080/ha/health
