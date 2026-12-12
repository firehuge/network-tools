"""No root-run systemd unit or sudoers rule may execute anything under /opt/mmit (owned by the non-root web user)."""
import pathlib, re
ROOT = pathlib.Path(__file__).resolve().parent.parent / "install" / "server"
bad, checked = [], 0
for f in sorted(ROOT.glob("*.service")):
    txt = f.read_text()
    m = re.search(r"(?m)^User=(\S+)", txt)
    if m and m.group(1) != "root": continue          # unprivileged unit (e.g. mmit.service)
    checked += 1
    for line in re.findall(r"(?m)^Exec\w*=(.*)$", txt):
        if "/opt/mmit" in line: bad.append(f"{f.name}: {line}")
assert checked >= 2, checked
for f in ("install.sh", "upgrade.sh"):
    for line in (ROOT / f).read_text().splitlines():
        if "NOPASSWD" in line and "/opt/mmit" in line: bad.append(f"{f}: sudoers {line.strip()}")
svc = (ROOT / "mmit-ntp.service").read_text()
assert "ExecStart=/usr/local/sbin/mmit-ntp-apply" in svc
assert 'install -o root -g root -m 0755 "$SRC/install/server/mmit-ntp-apply" /usr/local/sbin/mmit-ntp-apply' in (ROOT / "upgrade.sh").read_text()
assert not bad, bad
print(f"PASS {checked} root units: none execute under /opt/mmit; sudoers points at /usr/local/sbin")
print("ALL ROOT UNITS PASS")
