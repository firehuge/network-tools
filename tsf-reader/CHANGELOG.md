# Changelog

## 1.0.2 - 2026-12-01
Thanks to community feedback for reporting the drag-and-drop problem.
- Fixed: drag and drop in Firefox. Dropping a file anywhere other than the exact drop box made the browser open (or download) the file instead of loading it. The tool now accepts a dropped file anywhere on the page, and the drop box highlights while you drag.
- Fixed: the file picker is no longer deleted and rebuilt after each load; it is cleared after every pick, so choosing the same file twice in a row reloads it.
- Dropped files are captured at the moment of the drop (Firefox empties the drop data when the handler returns), and loads are queued so a second drop during a load cannot mix results.
- The drop box can be used from the keyboard (Tab, then Enter or Space).
- Tests: new `tests/test_dragdrop.mjs` covers drop, second-file and same-file flows in Firefox and Chrome.

## 1.0.1 - 2026-11-29
- Show version, build date and a Get the latest version link.
