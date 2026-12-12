import os,re,sys,requests
B="http://127.0.0.1:8811"; s=requests.Session()
pw=open("/tmp/p3/initial_admin_password.txt").read(); u=re.search(r"user(?:name)?:\s*(\S+)",pw,re.I); p=re.search(r"password:\s*(\S+)",pw,re.I)
r=s.post(B+"/login",data={"username":u.group(1) if u else "admin","password":p.group(1) if p else pw.strip()})
h=s.get(B+"/settings/time").text
ok=["host-managed (container)" in h, "Container install:" in h, "Time sync (NTP)" in s.get(B+"/health").text]
print(ok); sys.exit(0 if all(ok) else 1)
