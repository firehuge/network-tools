# Scheduled reports and migration of old email schedules (BETA)

**Reports > Scheduled reports** (`/reports/schedules`), or **Schedule this report** in any Download menu, runs a report on a timetable and delivers the file by email, into an archive in MMIT, or both. There are no schedules until someone creates one. A platform admin can switch the feature off.

## 1. Create a schedule

1. Open a list or report and set the filter you want. Choose Download > **Schedule this report**, or Reports > Scheduled reports > **New schedule**. The filter is the same one the export uses (`q`, `f_<column>`, `sort`, `cols`). Relative dates such as `f_created=:-7d..:today` are worked out on every run.
2. Pick the format: CSV, XLSX, JSON or PDF.
3. Pick when it runs and where it goes (email, archive, or both).
4. Save. The page shows the next run time. **Run now** tests it.

You can only choose reports you are allowed to open. An unknown filter column is refused when you save.

**When:** hourly, daily, weekdays, weekly, monthly (day 1 to 28), or a custom five-field cron expression (`minute hour day-of-month month day-of-week`, with lists, ranges, steps, names and `@daily`-style macros).
- Times use the server's display time zone and follow daylight saving. A time that does not exist on the spring-forward day is skipped that day; a repeated time on the fall-back day runs once.
- The shortest gap between runs is 15 minutes (a platform admin can change it).
- If the server was off at the run time, the run happens once when it comes back. Missed runs are never replayed, and pausing and resuming does not replay them either.

## 2. Who a schedule runs as

Every run uses **the schedule's owner, with the owner's permissions at that moment**: the same report access check as the Download menu, the same tenant scope, and the same per-user export rate limit (a run that hits the limit is retried a minute later and is not counted as a failure).

- If the owner is disabled or loses access to the report or the organisation, the run fails and produces no file.
- An administrator pressing **Run now** still runs the schedule as its owner, never with the administrator's rights.
- A platform admin can schedule one customer's report.

## 3. Delivery

**Email** uses the SMTP server in Settings.
- Recipients must be the owner's own address, or on the **allowed recipients** list for the schedule's organisation (Scheduled reports > Allowed email recipients). Organisation admins manage their own list; platform admins also keep a list for all organisations. Entries are `name@example.com` or `@example.com`.
- The list is checked when you save and again when the email is sent.
- The message body holds the title, row count, format, file name, SHA-256 and filters, never the data. The data is only in the attachment. Files over the size limit (default 10 MB) are not attached; download them from the archive.
- Email is plain SMTP or STARTTLS as configured, with no per-recipient encryption. Use the allow-list to limit where report data can go.

**Archive:** each file is kept under the data folder (`report_archive`) with its SHA-256, size and row count. Every download re-checks the hash; a changed file is refused, audited and alerted. Only the owner, the organisation's admins and platform admins can download, and the owner must still be allowed to open the report.

**Retention:** archived files are removed after the schedule's number of days (default 90, capped by the platform maximum, default 365) or when more than the schedule's run count are kept. Run records stay for 730 days.

Delivery to folders or webhooks is not included.

## 4. Failures, pause and resume

- A failed or partial run (for example, the archive was written but the email failed) raises a `REPORT_SCHEDULE` alert and shows on the schedule.
- After 5 failed runs in a row (setting), the schedule pauses itself and says why.
- **Pause** and **Resume** are on the schedule page. Resuming picks the next future time.
- **Send again** re-emails an archived file.
- Deleting a schedule removes its archived files and keeps the run records.

Each run writes an audit line: `report: scheduled run id=… sched=… key=… fmt=… rows=… sha=… status=… email=… archive=… trigger=schedule|manual owner=…`. Changes, downloads and settings changes are audited too.

## 5. Settings (platform admin)

Scheduling on/off; shortest gap (15 min); default and maximum retention (90 and 365 days); pause after N failures (5); largest email attachment (10 MB); schedules per user (25).

## 6. Old report email schedules are migrated, paused

The old "Email on a schedule" box on the report viewer is retired. It did not check who could see the report, which customer it belonged to, or who could receive it. On first start after the upgrade, each old schedule is moved to Scheduled reports as a **paused** schedule marked **needs review**. **Nothing is sent** until it has been reviewed.

What is carried over:
- The saved view's report and filter, converted to the current filter grammar. Anything that cannot be carried (grouping, sums, date windows, a negated list) is listed in the review note.
- The format and the owner.
- The frequency, mapped to 06:00 daily, Monday weekly or the 1st of the month.
- The organisation, only when the owner belongs to exactly one.
- Old rows are kept, disabled, and point to their replacement. An old schedule whose saved view no longer exists is dropped and audited.

While a schedule needs review, **Resume** and **Run now** are refused, and the schedule does not run.

### Review a migrated schedule (owner)

1. Open Reports > Scheduled reports and open the schedule marked **needs review**. Read the review note.
2. Choose **Edit**. Check the owner, organisation, filter and recipients. Recipients must be you or addresses on the allowed list.
3. Save. A valid save clears **needs review** but leaves the schedule **paused**.
4. Press **Resume**.

### Schedules an administrator must finish

A **platform administrator** must review:
- Schedules whose old owner was blank, or whose owner no longer exists. Only a platform admin can set or change the owner.
- Schedules whose owner is a platform-wide account, or belongs to several organisations (or none): choose the organisation, or leave it platform-wide on purpose.

To find them, open Scheduled reports and look for migrated schedules with no owner or with a review note asking for an organisation.

The old "Schedule this view" button on the report viewer now opens the new form with your filters filled in. The old "Send now" action sends nothing.
