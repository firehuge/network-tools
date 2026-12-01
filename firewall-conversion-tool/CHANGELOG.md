# Changelog

## 0.14.3 - 2026-12-01
Thanks to community feedback for reporting drag-and-drop problems in Firefox in sibling tools; fixed here too.
- Fixed: a file dropped anywhere other than the exact drop box made Firefox open the file instead of loading it. A dropped file is now accepted anywhere on the page, and the drop box highlights while you drag.
- Fixed: the file picker is cleared after every pick so choosing the same file twice in a row reloads it.
- Dropped files are captured at the moment of the drop (Firefox empties the drop data afterwards), and loads are queued so a second drop during a load cannot interleave with the first.
- The drop box can be used from the keyboard (Tab, then Enter or Space).
- Tests: new drag-and-drop regression test covers drop, drop-anywhere, second-file and same-file flows in Firefox and Chrome.
- This tool had no drop target at all: a backup file dragged onto the page was opened by the browser, replacing the page and losing the work in progress. A backup can now be dropped anywhere on the page and loads into Source; the picker is also cleared after each pick (backup and interface-map files).

