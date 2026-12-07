# Using the ACR web app (no IT background needed)

This guide walks you through the web app one click at a time. You do not need to know how certificates work.
If a word is unfamiliar, hover over the small **?** next to it.

> **Safe mode.** A yellow bar at the top means ACR only *practices*. It reads devices and shows what it would do,
> but it never changes a device. Your admin turns safe mode off when the team is ready.

## 1. Sign in

Open the address your admin gave you (for example `https://acr.example.com:8443`). Type your username and password, then click **Sign in**.

## 2. The Home page

The four coloured boxes are the whole story:

| Box | Means | What to do |
|---|---|---|
| **Healthy** (green) | Nothing to do. | Nothing. |
| **Expiring soon** (amber) | Runs out within 30 days. ACR renews these on its own when automatic install is on. | Usually nothing. Check the list if you are curious. |
| **Expired** (red) | Already ran out. People may see security warnings. | Open it and click **Renew now**, or tell your admin. |
| **Needs attention** (purple) | ACR tried and something went wrong, for example a wrong password. | Open it and read the plain-language message. |

Click any box to see exactly which certificates are in it. Below the boxes you will find **Next renewals** and **Recent activity**.

The first time you sign in, a **Getting started** checklist shows what is left to set up. It disappears once every step is done, or you can hide it.

## 3. Find a device

Click **Devices** in the left menu. Devices are organized like folders:

**Customer › Device type › Manufacturer › Device**, for example *Acme Corp › Firewall › Palo Alto Networks › acme-fw-01*.

- Click a name in the **Browse** tree to open that folder.
- To see *every* device of one kind, whatever the customer, use the chips under **All of a device type** (for example **Firewall**) or **All of a manufacturer** (for example **Palo Alto Networks**).
- The filter bar at the top combines everything: customer, type, manufacturer, status, crypto mode, "expiring within", and free text.
- **Copy link to this view** copies a link to exactly what you see, so you can send it to a colleague.

The **Crypto mode** badge shows whether a device runs in **FIPS-CC**, **FIPS**, or **Normal** mode. Choose **FIPS devices only** to list just the FIPS ones.
ACR reads the mode from the device. If it guesses wrong, an admin can override it on the device page under **Organize**.

## 4. Add a device (6 steps)

Click **Add a device** in the left menu.

1. **Manufacturer**: click the card for your device (for example *Palo Alto Networks*). Cards marked *live-verified* were tested on real equipment.
2. **Name & address**: give it a short name your team will recognize, type its IP address or host name, and pick the customer.
3. **Login**: the page shows each way ACR reaches this kind of device (**API**, **SSH** or **WinRM**) marked **Required**, **Optional** or **One of**. Fill in what is required. Open the guide at the top (for example *Create a least-privilege XML API account on a Palo Alto firewall*) to create a limited account for ACR. For Palo Alto and FortiGate you can click **Retrieve API token**: type the username and password once and ACR asks the device for a key; the password is not kept unless you tick the box. Logins are stored encrypted and never shown again.
4. **Test**: click **Test connection**. ACR logs in and reads the device's name and version. It changes nothing. A red message explains in plain words what to fix.
5. **Where it goes**: pick where the certificate is used on the device (for example *the management web page*). If you are not sure, keep the suggested choice.
6. **Done**: check the summary, then click **Save device**.

### Change how ACR logs in later

Open the device and scroll to **Connection**. Each method (API, SSH) has its own **Save** and **Test** button. Empty fields keep the saved value; tick *remove the saved value* to delete one. **Retrieve API token** gets a fresh key without typing it by hand.

## 5. Add or update a certificate (6 steps)

Click **Add a certificate**, or open a device and click **Add a certificate for this device**.

1. **Devices**: tick the devices that should get the certificate.
2. **Name**: type the web address people use, for example `vpn.acme.example`.
3. **Issuer**: pick who issues it. *Let's Encrypt* is for public names. *Your company CA* (AD CS) is for internal names. If a name is internal (for example `fw01`, `nas.local`, `dc01.corp` or `10.0.0.5`), public CAs are greyed out with the reason, because they will not issue for it.
4. **Strength**: keep **Recommended** unless you have a reason not to. Options a chosen device or issuer cannot use are greyed out, with the reason written underneath. For example, Cisco IOS XE only takes RSA, Let's Encrypt does not issue P-521, and FIPS devices cannot use post-quantum ML-DSA.
5. **Schedule**: keep *automatic* (ACR renews in good time) or choose how many days before expiry to renew. You can also pick a maintenance window. **Install renewals automatically** is off by default, so ACR only practises until you or your admin turn it on.
6. **Check and confirm**: read the summary. **Get the certificate now** is ticked, so ACR fetches it right away. Click **Create certificate** (or **Save changes**).

To change an existing certificate, open it and click **Change devices, strength or schedule**. To renew straight away, click **Renew now**.

## 6. Report: what expires in the next N days

Click **Expiring report**. Choose **Next 7 / 30 / 60 / 90 days** or **Everything**, or type your own number in **or days**. Combine this with the filters (customer, device type, manufacturer, FIPS only, public or internal names and so on).

- **CSV** and **Excel** download exactly what you see: the same filters and the columns you picked.
- **Print / Save as PDF** gives a clean printout with the filters and the time it was made.

## 7. Settings (admins only)

**Settings** appears in the menu for admins only.

- **Certificate sources**: add, edit, or turn off the services that issue certificates: Let's Encrypt (staging for practice, production for real), Microsoft AD CS, the built-in lab CA, and the other supported CAs. Each form explains every field and links to its setup guide ([Let's Encrypt](SETUP-LETSENCRYPT.md), [AD CS](ADCS.md)).
- **DNS & cloud accounts**: the account Let's Encrypt uses to prove you own a name. AWS Route 53 (zone ID, region, and either access keys or a role to assume) and Cloudflare (an API token limited to one zone) are built in. For Cloudflare, create the token as **Create Custom Token**, choose **Start with a Zone policy**, grant **DNS: Edit** and **Zone: Read** on one specific zone, and set a short expiry for tests.
- **Secrets are write-only.** Once saved, a password or key shows only as *saved*. Type a new value to replace it, or tick *Remove the saved value*. Secrets are encrypted, and the audit log records which fields changed, never their values.
- **Web certificate**: replaces the certificate on ACR's own page, with a guided choice of internal, internet-facing, or both, and an automatic rollback if the new one does not serve. See [WEB-CERTIFICATE.md](WEB-CERTIFICATE.md).
- **Test** checks the connection (it asks the CA for its directory, pings AD CS, lists one Route 53 record, or verifies a Cloudflare token and zone) and explains the result in plain words. Nothing is changed.
- **Where each value comes from**: every value is tagged **GUI**, **environment** (from the server's `.env` file), **default**, or **not set**. Values typed in the GUI win; the `.env` file keeps working as the fallback.
- Turning a source **off** stops new certificates from it. Existing certificates stay installed.
- Every form has a collapsible **guide** for that provider (for example the Route 53 IAM policy, or a Cloudflare token limited to one zone). Providers ACR cannot connect to yet (Azure DNS, GoDaddy, Namecheap and others) have a guide page and use **acme-dns CNAME delegation** or copy-paste records.
- **Domains & readiness**: type a name (for example `vpn.example.com`), pick the DNS account and the certificate source, and click **Check readiness**. ACR checks that the CA is allowed (CAA), that your registrar points at the DNS provider, and that it can add and remove a temporary test record (this takes up to 2 minutes). If something is missing, **Add required records…** shows exactly what it will add; click **Yes, add these records** to do it. ACR never removes records. With no DNS account it shows records to copy into your DNS host. DNS caches can take a few minutes to show changes.

## 7a. Tables and downloads

- Wide tables show the key columns. Click **Details** on a row for everything else, or use **Columns** to pick what you see (your browser remembers it; **Reset** goes back). On a phone, rows become cards.
- Long values are cut short: hover to see all of it, or click the copy icon.
- Every list (devices, certificates, targets, expiring report, audit log) has **CSV** and **Excel** buttons. Downloads follow your filters and columns and never include passwords or keys.

## 8. Everything else (Advanced)

Older and expert pages are under **Advanced** in the left menu: Bindings, Schedules & windows, Approvals, Users & access, Audit log, Export all keys, and the API. Nothing was removed.

### Users & access

Add people, assign a role (viewer, operator, approver, or admin), and optionally a team. **Admins do not need a team.** While role-based access is off, only the built-in admin can log in; users in the list cannot until you turn it on (the page tells you this). On each user you can change the role and teams, reset the password, disable or enable them, or delete them (you confirm first). You cannot remove or demote the last admin while role-based access is on if that would leave no way to sign in as an admin. To change your own password, click your name in the header.

![Users & access: edit, reset, disable and delete (synthetic data)](images/gui-users.png)

## 9. Updates

The bottom of the left menu always shows the version and build date, with **Get the latest version** (a link to the releases) and **Check for updates**. ACR only checks when you click that button; it never checks on its own.

## Light and dark

The round half-moon button at the top switches between light and dark. ACR remembers your choice.
