# Changelog

## 1.0.2 - 2026-12-01
Thanks to community feedback for reporting these.
- Fixed: after loading one file you had to refresh the page to load another. The drop box replaced its own contents, which deleted the hidden file picker, so clicking it did nothing afterwards. The picker is now kept for the life of the page.
- Fixed: drag and drop in Firefox. Dropping a file anywhere other than the exact drop box made the browser open the file instead of loading it. The viewer now accepts a dropped file anywhere on the page, and the drop box highlights while you drag.
- Fixed: choosing the same file twice in a row now reloads it (the picker is cleared after each load).
- Dropped files are now captured at the moment of the drop, which Firefox requires, and loads are queued so dropping a second file mid-load cannot mix results.
- The drop box can be used from the keyboard (Tab, then Enter or Space).
- Tests: new `tests/test_dragdrop.mjs` runs the drop, second-file and same-file flows in Firefox and Chrome.

## 1.0.1 - 2026-11-29
- Show version, build date and a Get the latest version link.
