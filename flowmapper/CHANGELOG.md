# Changelog

## 1.9.6 - 2026-12-01
Thanks to community feedback for reporting drag-and-drop problems in Firefox (found in sibling tools; fixed here too).
- Fixed: dropping a config file anywhere other than the exact drop box made Firefox open the file instead of loading it. A dropped file is now accepted anywhere on the page, and the drop box highlights while you drag.
- Fixed: the file picker is cleared after every pick so choosing the same file twice in a row reloads it (also for the route-table import).
- Dropped files are captured at the moment of the drop, and loads are queued so a second drop during a load cannot interleave with the first.
- The drop box can be used from the keyboard (Tab, then Enter or Space).
- Tests: new `tests/test_dragdrop.mjs` covers drop, drop-anywhere, second-file and same-file flows in Firefox and Chrome.
