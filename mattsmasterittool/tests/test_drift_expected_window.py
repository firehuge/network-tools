"""Config drift is 'expected' only while a change covers the device: In Progress, approved/scheduled within its window, or
Completed less than 30 minutes ago (by when it was actually finished, not its planned end)."""
import os, sys, tempfile, datetime as dt
D = tempfile.mkdtemp(); os.environ.setdefault("ITOPS_DB", os.path.join(D, "t.db")); os.environ.setdefault("DATA_DIR", D)
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
import app.main  # noqa: F401
from app import db; db.init() if hasattr(db, "init") else None
from app.db import ex
from app.p4 import netcfg
T = lambda m: (dt.datetime.now() + dt.timedelta(minutes=m)).strftime("%Y-%m-%d %H:%M:%S")
aid = ex("INSERT INTO assets(name,type,ip,status,demo) VALUES('LAB-FW-T','Firewall','192.0.2.9','up',0)")
def chg(status, start, end, actual_end=None):
    cid = ex("INSERT INTO changes(title,change_type,risk,status,start,end,actual_end) VALUES('t','Normal','Low',?,?,?,?)", (status, start, end, actual_end))
    ex("INSERT INTO change_items(change_id,kind,ref_id,label) VALUES(?,?,?,?)", (cid, "asset", aid, "LAB-FW-T")); return cid
def clear(): ex("DELETE FROM change_items WHERE ref_id=?", (aid,))
c = chg("Completed", T(-120), T(+60), actual_end=T(-45)); assert netcfg.open_change_for(aid) is None, "completed 45 min ago, planned end still ahead -> not expected"
print("PASS a change completed 45 min ago no longer covers new drift (even if its planned window is still open)")
clear(); c = chg("Completed", T(-60), T(-20), actual_end=T(-10)); assert netcfg.open_change_for(aid)["id"] == c
print("PASS a change completed 10 min ago still covers drift (pull lag)")
clear(); c = chg("In Progress", T(-300), T(-200)); assert netcfg.open_change_for(aid)["id"] == c
print("PASS an In Progress change covers drift even past its planned end")
clear(); c = chg("Scheduled", T(+180), T(+240)); assert netcfg.open_change_for(aid) is None
print("PASS a change scheduled for later today does not cover drift now")
print("ALL DRIFT EXPECTED WINDOW PASS")
