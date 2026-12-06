# Changelog

## 0.5.7 - 2026-12-05
- Fixed: an imported PAN-OS or Panorama XML backup now reports its full software version from `detail-version` (for example 12.1.9) instead of the train-level `version` attribute (12.1.0). The old value made the Panorama-older-than-firewall check raise a false error when Panorama and the firewall were on the same train. Found while testing a PAN-OS 12.1.9 lab firewall.

## 0.5.6 - 2026-12-01
Thanks to community feedback for reporting drag-and-drop problems in Firefox in sibling tools; fixed here too.
- Fixed: a file dropped anywhere other than the exact drop box made Firefox open the file instead of loading it. A dropped file is now accepted anywhere on the page, and the drop box highlights while you drag.
- Fixed: the file picker is cleared after every pick so choosing the same file twice in a row reloads it.
- Dropped files are captured at the moment of the drop (Firefox empties the drop data afterwards), and loads are queued so a second drop during a load cannot interleave with the first.
- The drop box can be used from the keyboard (Tab, then Enter or Space).
- Tests: new drag-and-drop regression test covers drop, drop-anywhere, second-file and same-file flows in Firefox and Chrome.

