"""customer_contacts.org_id NOT NULL (older installs) is rebuilt as nullable for global contacts; rows and ids kept."""
import os, sys, tempfile, sqlite3
d = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = os.path.join(d, "t.db"); os.environ.setdefault("DATA_DIR", d)
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
c = sqlite3.connect(os.environ["ITOPS_DB"])
c.executescript("""CREATE TABLE customer_contacts(id INTEGER PRIMARY KEY, org_id INTEGER NOT NULL, name TEXT NOT NULL, title TEXT, email TEXT,
  phone TEXT, phone2 TEXT, notes TEXT, active INTEGER DEFAULT 1, ts TEXT, updated_ts TEXT, updated_by TEXT);
INSERT INTO customer_contacts(id, org_id, name) VALUES(7, 3, 'Legacy');""" ); c.commit(); c.close()
import app.main  # noqa: F401  load the app in its normal order (db.init pulls p4 modules that import app.main)
from app import db
db.init() if hasattr(db, "init") else None
from app.p4 import custdir
custdir.migrate(); custdir.migrate()   # idempotent
c = sqlite3.connect(os.environ["ITOPS_DB"])
assert [r for r in c.execute("PRAGMA table_info(customer_contacts)") if r[1] == "org_id"][0][3] == 0
assert c.execute("SELECT id, org_id, name FROM customer_contacts").fetchall() == [(7, 3, "Legacy")]
c.execute("INSERT INTO customer_contacts(org_id, name) VALUES(NULL, 'Global')"); c.commit()
print("PASS custdir migrate: org_id nullable, legacy row kept"); print("ALL CUSTDIR MIGRATE PASS")
