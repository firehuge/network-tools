# High availability and load balancing

MMIT's built-in high availability is a **warm standby**: a second MMIT server that copies the primary on a schedule, stays read-only, and can be promoted if the primary fails. Running several active web servers behind a load balancer, with a shared external database, is **not supported in this beta**. The two layouts below, an AWS Application Load Balancer with Amazon RDS and an F5 load balancer with a database server, are design guidance only.

## What MMIT supports today

- One primary server reads and writes the local SQLite database.
- A warm standby pulls a snapshot from the primary, restores it, and refuses changes until an admin promotes it. A standby answers changes with "Standby node (read-only)".
- `/ha/health` returns 200 only on the active primary, so a load balancer or keepalived can send users to the primary. `/ha/status` returns only `{"ok": true}` or `{"ok": false}` to callers that are not signed in.

Why several active web servers do not work yet:

- The database is a local SQLite file. PostgreSQL is not yet a runtime backend, so the web servers cannot share one external database.
- Each server signs session cookies with its own session secret in its data directory.
- Background jobs and schedules run inside the app process.

## Set up a warm standby

Use two servers with the same MMIT version.

1. On the primary, open **Admin > System > Backup and restore** (`/settings/backup`). The page title is **MMIT backup, restore & HA**.
2. Under **High availability (warm standby)**, click **Issue standby token**. The token is shown once. Copy it now.
3. On the standby, open the same page. Under **Make this node a standby**, enter the **Primary URL** and the **Standby token**, set the **Sync interval (s)**, and leave **Verify TLS** ticked.
4. Click **Become standby**.
5. Click **Sync now** and check the role and last sync time at the top of the page.

[Screenshot: the Backup and restore page with the warm standby settings]

The standby pulls `/ha/snapshot` from the primary with the token. The snapshot includes the key ring, encrypted with the token, so the standby can open the primary's stored secrets.

## Fail over to the standby

1. Confirm the primary is down and will not come back and accept changes. Two primaries would each accept changes and drift apart.
2. On the standby, open **Admin > System > Backup and restore**.
3. Under **Promote to primary**, enter **Your password** and click **Promote to primary**.
4. Point users, agents and the load balancer health check at the promoted server. `/ha/health` now returns 200 there.
5. When the old primary returns, make it the new standby. Do not start it as a primary.

Changes made on the primary after the last sync are lost in a failover. A shorter sync interval reduces that loss. The default interval is 300 seconds, and the minimum is 30 seconds.

Upgrade the standby first, or both servers together. A newer primary can write backup and snapshot formats that an older standby cannot read.

## Health checks and failover

For a load balancer or keepalived in front of a primary and a warm standby:

1. Use `/ha/health` as the health check path over HTTPS.
2. Treat HTTP 200 as healthy. The standby returns 503, so it receives no user traffic while it is a standby.
3. After a promotion, the promoted server starts returning 200.

This sends traffic to whichever node is the primary. It does not split traffic across nodes.

## Load balancer to web nodes to RDS

**Design guidance, not yet verified in the lab.** This layout is not supported in this beta.

The target layout is an AWS Application Load Balancer, then two or more MMIT web servers, then Amazon RDS for the database. It would need all of the following, which MMIT does not have yet:

- PostgreSQL as a runtime database, so every web server reads and writes the same data.
- A shared session secret on every web server.
- Background jobs and schedules that run on only one server.

Until then, use one primary with a warm standby, and use the load balancer only to health-check and fail over to the promoted standby, as described above. RDS can still receive the optional PostgreSQL mirror as a reporting or disaster-recovery copy.

## F5 to web nodes to database

**Design guidance, not yet verified in the lab.** This layout is not supported in this beta.

The target layout is an F5 load balancer, then two or more MMIT web servers, then a database server. The same gaps apply: no shared runtime database, no shared session secret, and no single runner for background jobs.

What you can do today with an F5:

1. Put the F5 in front of the primary and the warm standby.
2. Terminate TLS on the F5, or pass TLS through to nginx on each MMIT server.
3. Use an HTTPS health monitor for `/ha/health`, and mark the pool member up only on HTTP 200.
4. Forward the original protocol so MMIT sees HTTPS, as the nginx chapter describes for `X-Forwarded-Proto`.
5. Promote the standby by hand if the primary fails, then check that the F5 sends traffic to it.
