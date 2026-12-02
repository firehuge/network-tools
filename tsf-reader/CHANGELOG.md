# Changelog

## 1.1.1 - 2026-12-02
- Fixed: status badges in the top bar (critical / warning / info counts) and severity tags could wrap onto two lines and spill out of their outline on narrow screens. They are now one-line inline boxes that wrap as a whole.

## 1.1.0 - 2026-12-02
- New: **Hide expired licenses** option (top bar, off by default, remembered in this browser). When on, expired licenses and their "License expired" alerts are left out of the dashboard, the findings list, the health score, the license list and the HTML/CSV exports. A note shows how many are hidden ("2 expired licenses hidden") with a **Show them** button. Licenses that are only expiring soon, and every other finding, still show.
- New: a **Hide this license** button on each "License expired" card hides just that one (remembered per device serial and license name).
- Compare honours the option for findings and health scores; its license-changes table stays complete.
- Exports say what was left out: the HTML report states the hidden count and the CSV ends with a note row.
- Tests: new `tests/test_hide_expired.mjs` (synthetic data only).

## 1.0.2 - 2026-12-01
Thanks to community feedback for reporting the drag-and-drop problem.
- Fixed: drag and drop in Firefox. Dropping a file anywhere other than the exact drop box made the browser open (or download) the file instead of loading it. The tool now accepts a dropped file anywhere on the page, and the drop box highlights while you drag.
- Fixed: the file picker is no longer deleted and rebuilt after each load; it is cleared after every pick, so choosing the same file twice in a row reloads it.
- Dropped files are captured at the moment of the drop (Firefox empties the drop data when the handler returns), and loads are queued so a second drop during a load cannot mix results.
- The drop box can be used from the keyboard (Tab, then Enter or Space).
- Tests: new `tests/test_dragdrop.mjs` covers drop, second-file and same-file flows in Firefox and Chrome.

## 1.0.1 - 2026-11-29
- Show version, build date and a Get the latest version link.
