# Changelog

## 0.1.3 - 2026-12-02
- Fixed: status badges (for example "1 found", "None seen", "Yes" under "In your config" on the readiness step) wrapped onto two lines and spilled out of their outlines in narrow columns. Badges are now one-line inline boxes, the status columns have a minimum width, and sentence-length badges wrap inside their own rounded box instead of splitting their outline.
- Audited every table and badge at 360, 768, 900, 1024 and 1280 px width in Chrome and Firefox (synthetic samples only).

## 0.1.2 - 2026-12-01
Thanks to community feedback for reporting drag-and-drop problems in Firefox in sibling tools; fixed here too.
- Fixed: a file dropped anywhere other than the exact drop box made Firefox open the file instead of loading it. A dropped file is now accepted anywhere on the page, and the drop box highlights while you drag.
- Fixed: the file picker is cleared after every pick so choosing the same file twice in a row reloads it.
- Dropped files are captured at the moment of the drop (Firefox empties the drop data afterwards), and loads are queued so a second drop during a load cannot interleave with the first.
- The drop box can be used from the keyboard (Tab, then Enter or Space).
- Tests: new drag-and-drop regression test covers drop, drop-anywhere, second-file and same-file flows in Firefox and Chrome.

