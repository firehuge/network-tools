# Scheduled reports

Reports > **Scheduled reports** (or **Schedule this report** in any Download menu) runs a report on a timetable and delivers the file by email, into an archive in MMIT, or both. There are no schedules until someone creates one, and a platform admin can switch the whole feature off.

## Make a schedule

1. Open a list or report, set the filter you want, then Download > **Schedule this report**. (Or Reports > Scheduled reports > **New schedule**.) The filter is the same one the export uses (`q`, `f_<column>`, `sort`, `cols`). Relative dates such as `f_created=:-7d..:today` are worked out on every run.
2. Pick the format (CSV, XLSX, JSON or PDF), the time, and where it goes.
3. Save. The page shows the next run time. **Run now** tests it.

**When.** Hourly, daily, weekdays, weekly or monthly (day 1 to 28), or a custom five-field cron expression (`minute hour day-of-month month day-of-week`, lists, ranges, steps and names; `@daily` style macros). Times are in the server's display time zone and follow daylight saving: a time that does not exist on the spring-forward day is skipped that day, a repeated time on fall-back runs once. The shortest allowed gap is 15 minutes (platform admins can change it). If the server was off at the run time, the run happens once when it comes back; it never replays every missed run. Pausing and resuming also does not replay.

## Who it runs as

Every run is done **as the schedule's owner, with the owner's permissions at that moment**: the same report access check as the Download menu, the same tenant scope as their session (a tenant user sees only their organisations; a schedule can be narrowed to one organisation; a platform admin can schedule one customer's report), and the same per-user export rate limit (a run that hits the limit is retried a minute later and is not counted as a failure). If the owner is disabled, loses the report or the organisation, the run fails and no data is produced. Pressing **Run now** as an administrator still runs as the owner, never with the administrator's rights.

## Delivery

- **Email** uses the SMTP server in Settings. Recipients must be the owner's own address or on the **allowed recipients** list for the schedule's organisation (Scheduled reports > Allowed email recipients; organisation admins manage their own list, platform admins also keep a list for all organisations; entries are `name@example.com` or `@example.com`). The list is checked when you save and again at send time. The message body has the title, rows, format, file name, SHA-256 and filters, never data. The data is only in the attachment (files over the size limit, default 10 MB, are not attached and need the archive). Subject starts with the report marking from Settings when one is set.
- **Archive** keeps each file under the data folder (`report_archive`, mode 0600) with its SHA-256, size and row count. Each download re-checks the hash: a changed file is refused, audited and alerted. Only the owner, the organisation's admins and platform admins can download, and the owner must still be allowed to open the report.
- **Retention.** Archived files are removed after the schedule's days (default 90, capped by the platform maximum, default 365) or when more than the schedule's run count are kept. The run record (time, rows, hash, status) stays for 730 days.

## Failures, pause and resume

A failed or partial run (for example, email failed but the archive was written) raises a `REPORT_SCHEDULE` alert through the normal alert channels and is shown on the schedule. After 5 failed runs in a row (setting) the schedule pauses itself and says why. **Pause** and **Resume** are on the schedule page; resuming picks the next future time. **Send again** re-emails an archived file. Deleting a schedule removes its archived files and keeps the run records.

## Audit

Each run writes `report: scheduled run id=… sched=… key=… fmt=… rows=… sha=… status=… email=… archive=… trigger=schedule|manual owner=…`. Creating, changing, pausing, resuming, deleting, running now, downloading, re-sending, allow-list changes and setting changes are audited too.

## Settings (platform admin, Scheduled reports page)

Scheduling on/off; shortest gap (15 min); default and maximum retention (90 and 365 days); pause after N failures (5); largest email attachment (10 MB); schedules per user (25).

## Not included

Delivery to folders or webhooks, a report builder, and a report builder. See docs/handoff/REPORT-SCHEDULING-STATUS.md.

## Schedules moved from the old report viewer

The old "Email on a schedule" box on the report viewer has been retired. Schedules you had there were moved to this page as **paused** schedules marked **needs review**, because the old feature did not check who could see what or who could receive it. Nothing is sent until you open each one, check the recipients (you or allow-listed addresses only), the organisation and the filter (a note lists anything that could not be carried over), save it, then press **Resume**. A schedule with no owner needs an administrator to choose one. On the report viewer, "Schedule this view" opens the new form with your filters filled in.
