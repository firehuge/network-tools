"""Phase 2 DEMO data. All rows flagged demo=1 or named DEMO and removed by Settings → Remove demo data."""
import datetime as dt, random, json
from .db import q, ex, now
def d(n): return (dt.date.today() + dt.timedelta(days=n)).isoformat()

def run():
    random.seed(11)
    # IPAM
    for site, vid, vn, cidr, gw, desc in [("Central DC", 10, "MGMT", "10.10.0.0/24", "10.10.0.254", "DEMO network management"),
                                          ("Central DC", 11, "VIRT", "10.10.1.0/26", "10.10.1.62", "DEMO hypervisors"),
                                          ("Central DC", 12, "SERVERS", "10.10.2.0/27", "10.10.2.30", "DEMO server VLAN (almost full)"),
                                          ("North Annex", 20, "ANNEX-MGMT", "10.20.0.0/28", "10.20.0.14", "DEMO annex")]:
        sid = ex("INSERT INTO subnets(site,vlan_id,vlan_name,cidr,gateway,description,demo) VALUES(?,?,?,?,?,?,1)", (site, vid, vn, cidr, gw, desc))
        if vid == 12:
            for i in range(1, 27): ex("INSERT INTO ip_addrs(subnet_id,ip,hostname,status,note) VALUES(?,?,?,?,?)", (sid, f"10.10.2.{i}", f"demo-host-{i}", "Allocated", "DEMO"))
    ex("INSERT INTO ip_addrs(subnet_id,ip,hostname,status,note) VALUES(1,'10.10.0.2','old-switch-dont-use','Allocated','DEMO duplicate (conflict example)')")
    from .main_p2 import ipam_sync_cmdb; ipam_sync_cmdb()
    # Finance
    for n, v, k, cat, cost, ren, aid in [("PAN-OS support + threat subs", "Palo Alto Networks", "Support", "Network", 14500, d(45), 1),
                                         ("Cisco SmartNet 9300", "Cisco", "Support", "Network", 2100, d(200), 3), ("F5 BIG-IP Premium support", "F5", "Support", "Network", 6800, d(20), 8),
                                         ("Splunk Enterprise 50GB/day", "Splunk", "License", "Security", 52000, d(110), None), ("VMware vSphere Foundation", "VMware (Broadcom)", "License", "Server", 38000, d(-5), 5),
                                         ("Lumen DIA 1G (annual)", "Lumen", "Circuit", "Network", 18000, d(300), None)]:
        ex("INSERT INTO contracts(name,vendor,kind,category,cost,start,renewal_date,owner,asset_id,notes,demo) VALUES(?,?,?,?,?,?,?,?,?,?,1)", ("DEMO " + n, v, k, cat, cost, d(-300), ren, "fin.demo", aid, ""))
    fy = dt.date.today().year + (1 if dt.date.today().month >= 10 else 0)
    for f in (fy - 1, fy, fy + 1):
        for cat, amt in [("Network", 60000), ("Server", 45000), ("Security", 55000), ("Cloud", 30000), ("Hardware refresh", 80000)]:
            ex("INSERT OR IGNORE INTO budgets(fy,category,amount,org_id) VALUES(?,?,?,NULL)", (f, cat, amt))
    # Projects
    pid = ex("INSERT INTO projects(name,owner,start,finish,status,description,demo) VALUES(?,?,?,?,?,?,1)", ("DEMO: Firewall refresh PA-3220 → PA-3410", "pm.demo", d(-10), d(60), "Active", "Replace EOL firewalls at Central DC"))
    for wbs, name, own, s, f, pct, h in [("1", "Planning", "pm.demo", -10, 5, 100, 16), ("1.1", "Requirements & BOM", "net.demo", -10, -2, 100, 8), ("1.2", "Procurement", "fin.demo", -2, 14, 40, 6),
                                         ("2", "Build", "net.demo", 15, 40, 0, 40), ("2.1", "Stage & config migration", "net.demo", 15, 30, 0, 24), ("2.2", "STIG hardening + ISSO review", "isso.demo", 30, 40, 0, 16),
                                         ("3", "Cutover change window", "net.demo", 45, 46, 0, 8), ("4", "Closeout & lessons learned", "pm.demo", 50, 60, 0, 6)]:
        tid = ex("INSERT INTO tasks(project_id,wbs,name,owner,start,finish,pct,est_hours) VALUES(?,?,?,?,?,?,?,?)", (pid, wbs, name, own, d(s), d(f), pct, h))
        for g, v in zip(["Network", "Server", "ISSO", "Finance", "PM"], random.choice([["R", "I", "C", "I", "A"], ["A", "", "R", "C", "I"], ["R", "C", "I", "", "A"]])):
            if v: ex("INSERT INTO raci(project_id,task_id,grp,val) VALUES(?,?,?,?)", (pid, tid, g, v))
        if pct: ex("INSERT INTO time_entries(task_id,who,day,hours,note) VALUES(?,?,?,?,?)", (tid, own, d(-3), h * pct / 100, "DEMO"))
    # Switch ports for demo switch/router
    for aid, n, pre in [(3, 48, "GigabitEthernet1/0/"), (4, 8, "xe-0/0/")]:
        for i in range(n):
            st = random.choice(["up"] * 5 + ["down", "disabled"]); vl = random.choice([10, 11, 12, 20])
            ex("INSERT INTO switch_ports(asset_id,ifname,status,vlan,description,demo) VALUES(?,?,?,?,?,1)", (aid, f"{pre}{i + (1 if aid == 3 else 0)}", st, vl, "" if st == "disabled" else f"DEMO port {i}"))
    # Certificates (internal CA + a weak one + scanned-style)
    from . import certs
    if not certs.ca_exists(): certs.ca_create()
    c1 = certs.ca_issue("demo-web01.internal", "10.10.2.21", days=20, owner_group="Server", asset_id=6, renew_days=10)
    certs.ca_issue("demo-splunk.internal", "", days=200, owner_group="Security", asset_id=None, auto_renew=0)
    # DEMO weak-certificate finding: build a compliant RSA-2048 / SHA-256 certificate (no weak key or SHA-1 signature is
    # generated at runtime), then record the demo finding's display fields as RSA-1024 with a SHA-1 signature so
    # demo-f5-mgmt.internal still shows as Weak in the certificate findings.
    from cryptography import x509; from cryptography.x509.oid import NameOID; from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import rsa
    k = rsa.generate_private_key(public_exponent=65537, key_size=2048); n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "demo-f5-mgmt.internal")])
    t = dt.datetime.now(dt.timezone.utc)
    c = x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(k.public_key()).serial_number(x509.random_serial_number()).not_valid_before(t - dt.timedelta(days=700)).not_valid_after(t + dt.timedelta(days=45)).sign(k, hashes.SHA256())
    i = certs.info(c); i.update(key_type="RSA", key_size=1024, sig_alg="SHA1-RSA")   # demo display fields only
    certs.upsert(i, [i], host="10.10.0.9", port=443, source="tls-probe", asset_id=8, owner_group="Network", last_scan=now())
    ex("UPDATE certs SET demo=1")
    # Cloud (DEMO accounts; pricing tries live Azure Retail API)
    from . import cloud
    a1 = ex("INSERT INTO cloud_accounts(provider,partition,name,account_ref,owner_group,project,status,demo) VALUES('aws','govcloud','DEMO GovCloud Prod','123456789012','Server','Mission App','DEMO data',1)")
    a2 = ex("INSERT INTO cloud_accounts(provider,partition,name,account_ref,owner_group,project,status,demo) VALUES('azure','government','DEMO Azure Gov Dev','0000-demo-sub','Network','SOC Tools','DEMO data',1)")
    A1, A2 = q("SELECT * FROM cloud_accounts WHERE id=?", (a1,), one=True), q("SELECT * FROM cloud_accounts WHERE id=?", (a2,), one=True)
    aws_demo_price = {"m5.xlarge": 0.242, "t3.medium": 0.052, "r5.2xlarge": 0.604}  # DEMO: GovCloud list prices approx, AWS Pricing API needs creds
    for rid, nm, sku, st, cpu in [("i-0demo01", "demo-app-01", "m5.xlarge", "running", 41.0), ("i-0demo02", "demo-jumpbox", "t3.medium", "running", 1.8),
                                  ("i-0demo03", "demo-db-01", "r5.2xlarge", "running", 12.5), ("i-0demo04", "demo-old-build", "t3.medium", "stopped", None)]:
        cloud.upsert_res(A1, rid, "VM", nm, "us-gov-west-1", sku, st, None, None, cpu, aws_demo_price[sku], "DEMO static GovCloud price", demo=1)
    cloud.upsert_res(A1, "vol-0demo9", "Disk", "vol-0demo9 (orphan)", "us-gov-west-1", "gp3 500GB", "available", None, None, None, 500 * 0.096 / 730, "DEMO $0.096/GB-mo", attached=0, demo=1)
    cloud.upsert_res(A1, "eipalloc-demo", "Public IP", "15.200.0.10", "us-gov-west-1", "EIP", "allocated", None, None, None, 0.005, "AWS public IPv4 $0.005/h", attached=0, demo=1)
    for rid, nm, sku, cpu in [("/subs/demo/vm/soc-sensor", "demo-soc-sensor", "Standard_D4s_v5", 63.0), ("/subs/demo/vm/test-vm", "demo-test-vm", "Standard_D2s_v5", 3.1)]:
        try: p, src = cloud.azure_price(sku, "usgovarizona")
        except Exception: p, src = None, None
        if p is None: p, src = {"Standard_D4s_v5": 0.242, "Standard_D2s_v5": 0.121}[sku], "DEMO fallback (offline)"
        cloud.upsert_res(A2, rid, "VM", nm, "usgovarizona", sku, "running", None, None, cpu, p, src, demo=1)
    for i in range(60):
        day = d(-i)
        for acc, svc, base in [(A1, "Amazon EC2", 38), (A1, "Amazon RDS", 22), (A1, "Amazon S3", 6), (A2, "Virtual Machines", 15), (A2, "Log Analytics", 9)]:
            cloud.add_cost(acc, day, svc, round(base * (1 + random.uniform(-.2, .25)) * (1.3 if i < 10 else 1), 2), "demo", demo=1)
    # Vendors: entitlements, circuits
    pan = q("SELECT id FROM vendors WHERE name='Palo Alto Networks'", one=True)["id"]; cis = q("SELECT id FROM vendors WHERE name='Cisco'", one=True)["id"]
    ex("INSERT INTO entitlements(vendor_id,asset_id,serial,contract_id,level,expires) VALUES(?,?,?,?,?,?)", (pan, 1, "PA3220X001", "DEMO-PAN-SUP-778812", "Premium 24x7", d(45)))
    ex("INSERT INTO entitlements(vendor_id,asset_id,serial,contract_id,level,expires) VALUES(?,?,?,?,?,?)", (cis, 3, "FCW2233L0AB", "DEMO-SNT-9300-4411", "SNT 8x5xNBD", d(200)))
    lum = q("SELECT id FROM contracts WHERE name LIKE '%Lumen%'", one=True)["id"]
    ex("""INSERT INTO circuits(carrier,circuit_id,ctype,bandwidth,a_site,z_site,asset_id,ifname,monthly_cost,contract_id,renewal_date,support_phone,support_email,status,notes,demo)
          VALUES('Lumen','DEMO-44/KFFN/123456/LVLC','DIA','1 Gbps','Central DC','Internet',4,'xe-0/0/0',1500,?,?,'+1-877-453-8353','repair@lumen.example','unknown','DEMO',1)""", (lum, d(300)))
    ex("""INSERT INTO circuits(carrier,circuit_id,ctype,bandwidth,a_site,z_site,asset_id,ifname,monthly_cost,renewal_date,support_phone,status,notes,demo)
          VALUES('AT&T Business','DEMO-BBEC.123456..ATI','MPLS','200 Mbps','Central DC','North Annex',3,'GigabitEthernet1/0/48',2200,?,'+1-888-613-6330','unknown','DEMO',1)""", (d(25),))
