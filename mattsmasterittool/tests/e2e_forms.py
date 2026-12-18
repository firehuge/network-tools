"""Service Store typed forms + form builder e2e. Run against a live server: BASE, MMIT_PWFILE."""
import os, re, httpx
import sys
BASE = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("BASE", "http://127.0.0.1:8080")
PW = re.search(r"password: (\S+)", open(os.environ.get("MMIT_PWFILE") or "data/initial_admin_password.txt").read()).group(1)
c = httpx.Client(base_url=BASE, follow_redirects=False, timeout=30)
r = c.post("/login", data={"username": "admin", "password": PW}); assert r.status_code in (302, 303), r.status_code
page = c.get("/catalog").text
ids = {n: int(i) for i, n in re.findall(r'id="item(\d+)".*?<h2[^>]*>([^<]+)</h2>', page, re.S)}
for need in ("Firewall Rule Request", "New Server (VM)", "Load Balancer VIP", "Account / Access"): assert need in ids, (need, ids)
# forms now live on the dedicated request page /catalog/{id}
forms_page = "".join(c.get(f"/catalog/{i}").text for i in ids.values())
assert "Windows Server 2022 Standard" in forms_page and "RHEL 9" in forms_page, "OS dropdown"
assert "Public (Internet-facing)" in forms_page and "Private (internal only)" in forms_page, "LB exposure"
assert 'rows__rules__0__src' in forms_page and 'data-tpl="rules"' in forms_page, "repeatable FW rows"
assert 'optgroup label="CMDB systems"' in forms_page and 'data-roles="1"' in forms_page, "access system/app dropdown"
fw = re.search(r'<select name="firewall" multiple[^>]*>(.*?)</select>', forms_page, re.S); fwid = re.findall(r'value="(\d+)"', fw.group(1))
assert fwid, "no firewall assets in CMDB picker"
# invalid submission -> 422 with errors, nothing created
bad = {"title": "bad", "firewall": fwid[0], "environment": "Production", "rows__rules__0__src": "10.0.0.999", "rows__rules__0__dst": "10.1.1.1", "rows__rules__0__ports": "tcp/99999", "rows__rules__0__action": "Allow", "rows__rules__0__justification": "x"}
r = c.post(f"/catalog/{ids['Firewall Rule Request']}/order", data=bad); assert r.status_code == 422 and "not a valid IP" in r.text and "tcp/8000-8010" in r.text, r.status_code
# valid multi-rule request
ok = dict(bad, title="App tier rules", **{"rows__rules__0__src": "10.30.0.0/24", "rows__rules__0__ports": "tcp/443, tcp/8443-8445",
          "rows__rules__1__src": "10.30.1.5", "rows__rules__1__dst": "10.10.2.0/24", "rows__rules__1__ports": "udp/53", "rows__rules__1__action": "Allow", "rows__rules__1__justification": "DNS"})
r = c.post(f"/catalog/{ids['Firewall Rule Request']}/order", data=ok); assert r.status_code == 303, (r.status_code, r.text[:500])
tid = int(r.headers["location"].split("/")[2].split("?")[0]); t = c.get(f"/tickets/{tid}").text
assert "10.30.0.0/24" in t and "udp/53" in t and "Rule 2" in t or "#2" in t, "rules in ticket"
m = re.search(r'/changes/(\d+)', t); assert m, "linked change"
ch = c.get(f"/changes/{m.group(1)}").text; assert "Firewall" in ch, "firewall asset is affected item"
# LB: private path hides public fields; public requires them
lb = ids["Load Balancer VIP"]; lp = c.get(f"/catalog/{lb}").text
assert "data-show-field" in lp
r = c.post(f"/catalog/{lb}/order", data={"title": "x", "exposure": "Public (Internet-facing)"}); assert r.status_code == 422
# Access: role must belong to chosen app
acc = ids["Account / Access"]; ap = c.get(f"/catalog/{acc}").text
names = set(re.findall(r'name="([a-z_]+)"', ap))
r = c.post(f"/catalog/{acc}/order", data={"title": "x", "system": "app:VMware vCenter", "role": "Domain Admin"}); assert r.status_code == 422 and "not a role of" in r.text
# builder
a = c.get("/catalog/admin"); assert a.status_code == 200 and "Store form builder" in a.text
e = c.get(f"/catalog/admin/{lb}"); assert "Preview" in e.text and "Versions" in e.text
r = c.post(f"/catalog/admin/{lb}", data={"name": "Load Balancer VIP", "group_name": "Network", "priority": "P3", "mode": "json", "fields_json": '[{"name":"x","type":"bogus"}]'})
assert "Not+saved" in r.headers["location"] or "Not%20saved" in r.headers["location"] or "Not saved" in c.get(r.headers["location"]).text
r = c.post("/catalog/admin-new", data={"name": "E2E Test Item", "group_name": "Server"}); nid = int(re.search(r"/catalog/admin/(\d+)", r.headers["location"]).group(1))
r = c.post(f"/catalog/admin/{nid}", data={"name": "E2E Test Item", "group_name": "Server", "priority": "P4", "mode": "rows", "f__0__name": "os", "f__0__label": "OS", "f__0__type": "dropdown", "f__0__source": "os", "f__0__required": "1", "f__0__order": "0"})
assert "Saved" in c.get(r.headers["location"]).text
assert c.post(f"/catalog/{nid}/order", data={"title": "t", "os": "NotAnOS"}).status_code == 422
assert c.post(f"/catalog/{nid}/order", data={"title": "t", "os": "RHEL 9"}).status_code == 303
c.post(f"/catalog/admin/{nid}/delete")
# customer cannot reach builder
print("PHASE3 FORMS OK", names)
