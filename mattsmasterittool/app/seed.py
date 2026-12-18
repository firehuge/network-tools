"""Demo seed data. Everything here is labeled DEMO and can be wiped from Settings."""
import secrets, json, datetime as dt, os
from .db import ex, q, hashpw, now, DATA_DIR

def d(days): return (dt.date.today() + dt.timedelta(days=days)).isoformat()

def run():
    users = [("admin","Platform Admin","Admin"),("net.demo","Nina Network (demo)","Network"),("srv.demo","Sam Server (demo)","Server"),
             ("isso.demo","Ivy ISSO (demo)","ISSO"),("fin.demo","Fred Finance (demo)","Finance"),("pm.demo","Paula PM (demo)","PM"),("cust.demo","Carl Customer (demo)","Customer")]
    # Every seeded account gets its own random password (no shared demo password).
    pws = {u: secrets.token_urlsafe(12) for u, _n, _g in users}
    for u,n,g in users:
        ex("INSERT INTO users(username,pw_hash,name,email,groups) VALUES(?,?,?,?,?)",(u,hashpw(pws[u]),n,f"{u}@example.mil",g))
    path = os.path.join(DATA_DIR,"initial_admin_password.txt")
    with open(path,"w") as f:
        f.write("Sample-data install (MMIT_SEED_DEMO=1). Each seeded account has its own random password.\n"
                "Change them in Users after first login (or wipe the sample data from the dashboard), then delete this file.\n")
        f.write("password: " + pws["admin"] + "   (admin)\n")
        for u, _n, _g in users[1:]: f.write(f"{u} password: {pws[u]}\n")
    os.chmod(path,0o600)
    A=[("DEMO-FW-01","Firewall","Palo Alto Networks","PA-3220","PAN-OS 10.2","PA3220X001","10.10.0.1","Central DC","Network",d(400),18500),
       ("DEMO-FW-02","Firewall","Fortinet","FortiGate 100F","FortiOS 7.2","FG100F0002","10.20.0.1","North Annex","Network",d(-30),4200),
       ("DEMO-SW-CORE","Switch","Cisco","Catalyst 9300","IOS XE 17.9","FCW2233L0AB","10.10.0.2","Central DC","Network",d(150),9800),
       ("DEMO-RTR-WAN","Router","Juniper","MX204","Junos 21.4","JN11AA0001","10.10.0.3","Central DC","Network",d(900),32000),
       ("DEMO-ESXI-01","Hypervisor","VMware","ESXi","ESXi 7.0","HPE-DL380-77","10.10.1.10","Central DC","Server",d(60),14000),
       ("DEMO-WEB-01","Server","Canonical","Ubuntu Linux","Ubuntu 22.04","VM-0001","10.10.2.21","Central DC","Server",d(1300),0),
       ("DEMO-DC-01","Server","Microsoft","Windows Server","Windows Server 2019","VM-0002","10.10.2.10","Central DC","Server",d(800),1200),
       ("DEMO-F5-01","Load Balancer","F5","BIG-IP i5800","TMOS 16.1","F5-ABCD-1234","10.10.0.9","Central DC","Network",d(20),21000)]
    for i,a in enumerate(A):
        ex("""INSERT INTO assets(name,type,vendor,model,os_version,serial,ip,site,owner_group,eol_date,cost,snmp_community,agent_token,demo,status,cpu,mem,disk,last_seen,iface_up,iface_down)
              VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,1,?,?,?,?,?,?,?)""",
           a+("public" if a[1] in ("Firewall","Switch","Router","Load Balancer") else None, secrets.token_hex(16) if a[1] in("Server","Hypervisor") else None,
              ["up","up","warn","up","up","up","down","up"][i],[22,35,81,12,64,18,None,40][i],[40,55,70,30,78,45,None,60][i],[30,20,15,10,82,55,None,35][i],now(),
              [8,6,46,4,None,None,None,4][i],[0,1,2,0,None,None,None,0][i]))
    cat=[("Firewall Rule Request","🧱","Open a port / allow traffic between systems","Network","P3",["Source IP/Subnet","Destination IP/Subnet","Port/Protocol","Business justification"],1),
         ("New Server (VM)","🖥️","Linux or Windows virtual server","Server","P3",["OS (Ubuntu/RHEL/Windows)","vCPU","RAM (GB)","Disk (GB)","Purpose"],1),
         ("Load Balancer VIP","⚖️","New virtual IP / pool on F5","Network","P3",["App name","Pool members","Port","Health check URL"],1),
         ("Database","🗄️","PostgreSQL / SQL Server instance","Server","P3",["Engine","Size (GB)","Backup policy"],0),
         ("Application Build / Deploy","🚀","Build and deploy an application release","Server","P3",["Repo URL","Environment","Release window"],1),
         ("Switch Port Change","🔌","VLAN / enable / disable a switch port","Network","P4",["Switch","Port","VLAN","Description"],1),
         ("Account / Access","🔑","New user, group, or access request","ISSO","P4",["User","System","Role needed"],1),
         ("Report a Problem","🚨","Something is broken","Server","P2",["What is broken?","Since when?"],0),
         ("New Certificate Request","🔐","Request a new internal CA or public ACME TLS certificate","Server","P3",["Common Name","Scope","Key algorithm","Business justification"],1),
         ("DNS Change Request","🌐","Add or update an internal or public DNS record (with optional reverse PTR)","Network","P3",["Scope","Zone / Domain","Record type","Record name","Value / IP"],1)]
    for c in cat: ex("INSERT INTO catalog(name,icon,description,group_name,priority,fields,needs_change) VALUES(?,?,?,?,?,?,?)",(c[0],c[1],c[2],c[3],c[4],json.dumps(c[5]),c[6]))
    t=now()
    for title,g,p,s,h in [("DEMO: DEMO-DC-01 not responding","Server","P1","New",-5),("DEMO: Open 443 from 10.30.0.0/24 to WEB-01","Network","P3","In Progress",-20),
                          ("DEMO: Renew F5 support contract","Finance","P3","New",-50),("DEMO: STIG scan findings for ESXi","ISSO","P2","Waiting",-2)]:
        created=(dt.datetime.now()+dt.timedelta(hours=h)).replace(microsecond=0)
        due=created+dt.timedelta(hours={"P1":4,"P2":8,"P3":24,"P4":72}[p])
        ex("INSERT INTO tickets(title,description,requester,group_name,priority,status,created,due,demo) VALUES(?,?,?,?,?,?,?,?,1)",(title,"Demo ticket","cust.demo",g,p,s,str(created),str(due)))
    cid=ex("INSERT INTO changes(title,description,change_type,risk,requester,start,end,status,backout,demo) VALUES(?,?,?,?,?,?,?,?,?,1)",
           ("DEMO: PAN-OS upgrade 10.2 -> 11.1 on DEMO-FW-01","Upgrade HA pair","Normal","High","net.demo",d(3)+" 22:00",d(4)+" 02:00","Pending Approval","Roll back to previous partition"))
    for i,g in enumerate(["Network","ISSO","Admin"]): ex("INSERT INTO change_approvals(change_id,step,group_name,decision) VALUES(?,?,?,?)",(cid,i+1,g,"Approved" if i==0 else "Pending"))
    ex("INSERT INTO changes(title,description,change_type,risk,requester,start,end,status,backout,demo) VALUES(?,?,?,?,?,?,?,?,?,1)",
       ("DEMO: Monthly Windows patching","Patch Tuesday","Standard","Low","srv.demo",d(9)+" 20:00",d(9)+" 23:00","Approved","Uninstall KB"))
    # Sample demo CVEs (offline fallback; real ones come from NVD/KEV fetch)
    for cve,s,cv,kev,aid in [("CVE-2024-3400","DEMO sample: PAN-OS GlobalProtect command injection",10.0,1,1),("CVE-2023-20198","DEMO sample: Cisco IOS XE Web UI privilege escalation",10.0,1,3),
                             ("CVE-2024-21762","DEMO sample: FortiOS SSL VPN out-of-bounds write",9.8,1,2),("CVE-2023-46747","DEMO sample: F5 BIG-IP config utility auth bypass",9.8,1,8),
                             ("CVE-2024-37085","DEMO sample: VMware ESXi AD integration auth bypass",6.8,1,5),("CVE-2024-6387","DEMO sample: OpenSSH regreSSHion",8.1,0,6)]:
        ex("INSERT OR IGNORE INTO cves(cve_id,summary,cvss,severity,kev,published,source) VALUES(?,?,?,?,?,?,?)",(cve,s,cv,"CRITICAL" if cv>=9 else "HIGH" if cv>=7 else "MEDIUM",kev,"2024","demo"))
        ex("INSERT OR IGNORE INTO asset_cves(asset_id,cve_id) VALUES(?,?)",(aid,cve))
    from .compliance_data import CONTROLS
    for c in CONTROLS: ex("INSERT INTO controls(framework,control_id,title,device_type,severity,check_text,ansible_hook) VALUES(?,?,?,?,?,?,?)",c)
    import random; random.seed(7)
    for a in q("SELECT id,type FROM assets"):
        for c in q("SELECT id FROM controls WHERE device_type IN (?, 'Any')",(a["type"],)):
            ex("INSERT INTO compliance(asset_id,control_pk,status,ts,who) VALUES(?,?,?,?,?)",(a["id"],c["id"],random.choice(["Pass","Pass","Pass","Fail","Not Reviewed","N/A"]),t,"demo"))
    ex("INSERT INTO audit(ts,who,action) VALUES(?,?,?)",(t,"system","Seeded demo data"))
