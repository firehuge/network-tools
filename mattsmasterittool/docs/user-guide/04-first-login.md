# First login and setup

A fresh install has no users and no default password. The first person who opens MMIT creates the platform admin account.

## Create the platform admin

1. Open the address the installer printed in a browser.
2. MMIT sends you to **/setup/first-admin**. If an account already exists, this page sends you to the sign-in page instead.
3. Enter a username. It must be 2 to 64 characters, using letters, digits, and the characters `.`, `_`, `@` and `-`.
4. Optionally enter a display name and an email address.
5. Enter a password and confirm it. The password must be at least 12 characters, contain at least one letter and one digit, and not be a commonly used password.
6. Leave the MFA checkbox unticked unless you have a reason not to. Multi-factor authentication is required for admins from the first run.
7. Click **Create admin & sign in**.

If you kept the default, MMIT takes you to the MFA setup page next. If you ticked the box to not require MFA for admins, MMIT takes you to the home page. You can turn MFA on later under the sign-in security settings.

## Sign in

1. Open the MMIT address. The sign-in page asks for your username and password.
2. If MFA is set up for your account, MMIT asks for the second factor.
3. If your organization uses single sign-on, a smart card or a passkey, the sign-in page shows those buttons when they are enabled.

After several failed sign-ins, the account is locked for a while. Wait 15 minutes, or ask another admin to clear the lockout or reset the password in **Admin > Users & access > Users**.

[Screenshot: the sign-in page]

## First-run checklist

1. Open **Admin > System > Set-up guide** (`/setup/checklist`) and work through it.
2. Set **Server URL** in **Admin > System > General settings** (`/settings`) to the address that agents and users will use. Agent install commands use this value.
3. Check **Admin > System > Clock and time zone** (`/settings/time`).
4. Take a first backup in **Admin > System > Backup and restore** (`/settings/backup`).
5. Open **Network & Servers > Monitoring > Devices** (`/monitoring`). Add your first server with **Add Agent**, or your first device with **Add Device**.

## Sample data

Sample data is off by default. To try MMIT with sample data, install with `MMIT_SEED_DEMO=1`. That writes a file with a separate random password for each seeded account. Change those passwords, then delete the file, and wipe the sample data from the dashboard when you are done.

## Screenshot

[Screenshot: the first-admin page]
