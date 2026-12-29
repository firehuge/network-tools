# Appendix C. FAQ

Answers to common questions about using and running MMIT, which is in public beta.

## Is MMIT free?

Yes. MMIT is self-hosted, free and open source under the Apache License 2.0. It is provided as-is, without warranty. If you fork or rebrand it, you must use a different name and logo and keep the attribution in the `NOTICE` file.

## What does BETA mean for me?

MMIT works, and it is tested in a lab and against vendor developer sandboxes, but menu labels, pages and API details may change between beta releases. Try it in a lab or a small environment first. Keep backups and test a restore before you rely on it. Security fixes are applied to the latest public beta release.

## Where do I find the version?

The footer shows the version. So does the **About** page. Include this version when you report a problem.

## Is there a default password?

No. A fresh install has no users and no default password. It sends you to **/setup/first-admin** to create the platform admin. That account is asked to set up multi-factor authentication unless you opted out during setup.

## Does MMIT need internet access?

No for normal use. The web app serves its own pages, styles, scripts and fonts, and servers, agents and network devices can be on your own network. You do need internet access, or a local copy of the needed packages, to install it: the installers fetch Python and system packages. Some optional features also contact outside services, such as live DNS checks, software lifecycle lookups and update checks. See *Install MMIT offline*.

## Is my data sent anywhere?

Your data is stored on your own MMIT server. Checks, scans, syncs, patching and config exports are off until an admin enables them or starts them. When enabled features send data out, it goes to the service that feature uses, for example a webhook, an email server, an off-box backup destination or an optional AI service. **Check for updates** makes a read-only request to the release site only when an admin clicks it. The updater has no background checks and no telemetry. Set `MMIT_UPDATE_DISABLED=true` to turn that button off.

## Which database does MMIT use?

MMIT uses a local SQLite database by default. SQLCipher is an opt-in choice that encrypts the local database. PostgreSQL is not supported as the runtime database yet. MMIT refuses to start if `MMIT_DB_ENGINE=postgresql` is set. You can optionally copy each backup to PostgreSQL as a mirror, but MMIT does not read from that copy. Work on PostgreSQL support is under way; there is no release date for it.

## Can two servers share one database?

No. Each primary server reads and writes its own local database. Do not put the data directory on a network file share that several servers mount. The supported setup with two servers is a primary plus a warm standby: the standby copies the primary on a schedule and stays read-only until an admin promotes it. Changes made after the last sync are lost in a failover.

Running several active web servers behind a load balancer, such as an AWS Application Load Balancer with Amazon RDS or an F5 load balancer with a shared database, is not supported yet. Work on this is under way; there is no release date for it. See Part VI.

## What do I do if I lose an admin password?

Ask another admin who can manage your account to reset it:

1. That admin opens **Admin > Users & access > Users** (`/admin/users`) and selects your account.
2. Under **Account**, they click **Reset password (temporary, shown once)**. If your account has an email address and mail is set up, they can instead click **Email a one-time reset link**.
3. Sign in with the temporary password. MMIT requires you to change it.

The temporary password is shown only once. A reset signs the account out of all its sessions. An emailed reset link works once and expires after 30 minutes.

Self-service **Forgot password?** on the sign-in page is off by default. A platform admin can turn it on under **Self-service password reset** on the **Users & access** page. It works only for local accounts with an email address. Accounts that sign in with single sign-on, a directory or a smart card reset their password with their own identity provider.

Keep a second admin account, because one admin can reset another. If the only admin password is lost, someone who can run commands on the MMIT server as the account that owns the MMIT database, or as a Windows administrator, can run the local admin reset command. The steps for Linux and Windows are in `docs/ADMIN-RECOVERY.md`.

The command sets a new password that must be changed at the next sign-in, and signs the account out everywhere. It also revokes that account's API clients and tokens, MCP tokens and unused agent enrollment tokens, and turns off the inbound webhooks it created. Integrations that use them will need new ones. MFA stays on unless you choose to clear it, and the reset is recorded in the audit log.

If you are only locked out after failed sign-ins, wait and try again. The first lockout lasts one minute for an account, or five minutes for a network address. Each further lockout lasts longer, up to an hour by default, or another admin can click **Clear sign-in lockout**.

## How do I add users and set roles?

1. Open **Admin > Users & access > Users** (`/admin/users`).
2. Under **Create user**, enter a username and, optionally, a full name and email address.
3. Choose a role template and, if needed, the customers that user can see.
4. Click **Create** and copy the temporary password, which is shown once. The user must change it at first sign-in. MMIT does not email it.
5. To change someone's access later, open the user, change **Role template**, **Customer scope**, **Customers** or **Extra roles**, and click **Save access**.

Give each person the least access they need. On the same user page, **Disable** stops an account from signing in and ends its sessions, and **Reset MFA** clears the user's second factor so they enroll again when required.

## Where are my data and backups stored?

On a default Linux install, the data directory is `/opt/mmit/data`, and the database is `/opt/mmit/data/itops.db`. The same directory also holds the session secret, the key ring, uploads and attachments, unless the key ring was moved with `MMIT_KEY_DIR`. A container install keeps its data in the `mmit-data` volume.

Backups are managed in **Admin > System > Backup and restore** (`/settings/backup`). They are stored in `mmit-backups` inside the data directory unless another folder is set. Backups are scheduled every 24 hours by default, keeping the newest 14. Set **Every N hours** to 0 to turn scheduled backups off. Keep an off-box copy too.

A backup does not include the master key ring. Export the key escrow from **Admin > Sign-in security > Encryption** (`/admin/crypto`) and store it apart from the backups.

## How do I upgrade MMIT?

1. Take a backup and export the key escrow.
2. As a platform admin, click **Check for updates** in the footer, then **Download and verify**. On an offline server, copy the release files over and verify them yourself.
3. Run the upgrade from the unpacked release. On Linux this is `sudo MMIT_ACCEPT_LICENSE=yes bash install/server/upgrade.sh`.

If you run a warm standby, upgrade the standby first or upgrade both servers together. See the *Upgrades* chapter in Part VI.

## How do I roll back an upgrade?

If the upgrade script fails after saving its backup, it restores the previous code and database itself. Those saved copies are in `data/backups/upgrade/`. To go back after a successful upgrade, stop MMIT, restore both the previous app code and the database backup that matches it, then start MMIT again.

## How do I check a release signature?

1. Verify `SHA256SUMS.sig` with the MMIT release public key, using a copy of the key you already trust:

   ```bash
   python scripts/sign_sums.py verify --pubfile install/keys/mmit-release-ed25519.pub SHA256SUMS SHA256SUMS.sig
   ```

2. Run `sha256sum -c SHA256SUMS` to check the downloaded files. If you downloaded only some of them, add `--ignore-missing`, and still make sure every file you downloaded says `OK`.
3. Do not install the files if either check fails.

See *Signed-release verification* in Part VI for the full procedure.

## What does sandbox-tested mean?

It means the check was tested against a test suite or a simulated environment, for example Moto for AWS, and not on a real device or cloud account. **Live device** means it ran on real lab hardware or a virtual machine. **Public API** means it ran against a vendor developer sandbox or a live public service. See Appendix B.

## Are the compliance results an official certification?

No. MMIT reports readiness and findings for the records and evidence it has. The Certification Pack itself says that its scores are readiness measures, not a third-party certification. An official certification still needs the assessment that the standard or program requires. Crosswalks show control IDs and mappings only; MMIT ships no licensed standard text.

## How do I report a problem?

Open an issue in the firehuge/network-tools repository on GitHub. Include the MMIT version from **About**, what you did, what you expected and what happened. **Admin > System > Diagnostics** (`/diagnostics`) lists health checks and can download a support file with secrets and customer record contents removed. Review the file before you attach it to a public issue.

Do not open a public issue for a security vulnerability. Report it privately through GitHub Private Vulnerability Reporting, as described in `SECURITY.md`.
