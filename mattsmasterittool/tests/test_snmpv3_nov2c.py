"""SNMPv3-only: encryption helpers, v2c rejection, and no leftover v2c poll path."""
import os, re, sqlite3, tempfile, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

POLL_FILES = [
    "app/monitor.py",
    "app/agents.py",
    "app/main.py",
    "app/main_p2.py",
    "app/p4/topo.py",
    "app/p4/dcimx.py",
]
# These are the live poll / discovery / walk paths. CommunityData or a 'public'
# fallback in them would mean v2c still works.
FORBIDDEN = [
    r"CommunityData\(",
    r"community\)\s+or\s+[\"']public[\"']",
    r"or\s+[\"']public[\"']",
    r"mpModel\s*=\s*1",
]

class TestSnmpv3Policy(unittest.TestCase):
    def test_no_v2c_poll_path(self):
        hits = []
        for rel in POLL_FILES:
            text = (ROOT / rel).read_text()
            # ignore comments and this file's own strings by stripping full-line comments
            code = "\n".join(ln for ln in text.splitlines() if not ln.strip().startswith("#"))
            for pat in FORBIDDEN:
                for m in re.finditer(pat, code):
                    # allow the explicit rejection error strings
                    line = code[max(0, m.start()-80):m.end()+80]
                    if "not used" in line or "not supported" in line or "required" in line:
                        continue
                    hits.append(f"{rel}: {pat} :: {line.strip()[:160]}")
        self.assertEqual(hits, [], "v2c poll path still present:\n" + "\n".join(hits))

    def test_normalize_rejects_v2c_md5_des_noauth(self):
        from app import snmpv3
        with self.assertRaises(ValueError):
            snmpv3.normalize({"version": "2c", "community": "public", "user": "u", "auth_key": "abcdefgh", "priv_key": "abcdefgh"})
        with self.assertRaises(ValueError):
            snmpv3.normalize({"user": "u", "auth_proto": "MD5", "auth_key": "abcdefgh", "priv_key": "abcdefgh"})
        with self.assertRaises(ValueError):
            snmpv3.normalize({"user": "u", "auth_key": "abcdefgh", "priv_proto": "DES", "priv_key": "abcdefgh"})
        with self.assertRaises(ValueError):
            snmpv3.normalize({"user": "u", "sec_level": "noAuthNoPriv", "auth_key": "abcdefgh", "priv_key": "abcdefgh"})
        with self.assertRaises(ValueError):
            snmpv3.normalize({"user": "u", "sec_level": "authNoPriv", "auth_key": "abcdefgh"})
        n = snmpv3.normalize({"user": "u", "sec_level": "authNoPriv", "auth_key": "abcdefgh", "auth_proto": "SHA256", "authnopriv_ack": True})
        self.assertEqual(n["sec_level"], "authNoPriv")
        n = snmpv3.normalize({"user": "mmit", "auth_proto": "SHA-256", "auth_key": "abcdefgh", "priv_proto": "AES-256", "priv_key": "ijklmnop"})
        self.assertEqual(n["auth_proto"], "SHA256")
        self.assertEqual(n["priv_proto"], "AES256")
        self.assertEqual(n["sec_level"], "authPriv")
        v = snmpv3.public_view(n)
        self.assertNotIn("auth_key", v)
        self.assertNotIn("priv_key", v)
        self.assertNotIn("community", v)
        self.assertTrue(v["configured"])

    def test_migrate_flags_then_nulls_community(self):
        from app import db, snmpv3
        prev = os.environ.get("ITOPS_DB")
        td = tempfile.mkdtemp(prefix="mmit-snmp-")
        os.environ["ITOPS_DB"] = str(Path(td) / "itops.db")
        # re-bind DATA_DIR? db.DATA_DIR is set at import from env. Use raw sqlite on a side db
        # Call migrate against the package db only if we can isolate. Use a direct sqlite and
        # monkeypatch conn.
        path = Path(td) / "itops.db"
        c = sqlite3.connect(path)
        c.execute("CREATE TABLE assets(id INTEGER PRIMARY KEY, name TEXT, snmp_community TEXT, snmp_v3 TEXT, org_id INTEGER)")
        c.execute("CREATE TABLE settings(k TEXT PRIMARY KEY, v TEXT)")
        c.execute("CREATE TABLE dcim_pdu_poll(pdu_id INTEGER PRIMARY KEY, community TEXT, snmp_v3 TEXT)")
        c.execute("INSERT INTO assets(id,name,snmp_community) VALUES(1,'sw','secret-community')")
        c.execute("INSERT INTO assets(id,name,snmp_community,snmp_v3) VALUES(2,'fw','old-comm','already-v3')")
        c.execute("INSERT INTO assets(id,name) VALUES(3,'no-snmp')")
        c.execute("INSERT INTO dcim_pdu_poll(pdu_id,community) VALUES(9,'pdu-comm')")
        c.commit(); c.close()
        real_conn = db.conn
        def fake_conn():
            c = sqlite3.connect(path)
            c.row_factory = sqlite3.Row
            return c
        db.conn = fake_conn
        try:
            n = snmpv3.migrate()
            self.assertEqual(n, 2)
            c = sqlite3.connect(path); c.row_factory = sqlite3.Row
            rows = {r["id"]: r for r in c.execute("SELECT * FROM assets")}
            self.assertIsNone(rows[1]["snmp_community"])
            self.assertEqual(rows[1]["snmp_needs_v3"], 1)
            self.assertEqual(rows[1]["snmp_had_v2c"], 1)
            self.assertIsNone(rows[2]["snmp_community"])
            self.assertEqual(rows[2]["snmp_needs_v3"], 0)
            self.assertEqual(rows[2]["snmp_had_v2c"], 1)
            self.assertEqual(rows[2]["snmp_v3"], "already-v3")
            self.assertFalse(rows[3]["snmp_needs_v3"] or 0)
            pdu = c.execute("SELECT * FROM dcim_pdu_poll WHERE pdu_id=9").fetchone()
            self.assertIsNone(pdu["community"])
            self.assertEqual(pdu["snmp_needs_v3"], 1)
            cnt = c.execute("SELECT v FROM settings WHERE k='snmp_v2c_migrated_count'").fetchone()[0]
            self.assertEqual(int(cnt), 2)
            # second run is idempotent
            self.assertEqual(snmpv3.migrate(), 0)
        finally:
            db.conn = real_conn
            if prev is None:
                os.environ.pop("ITOPS_DB", None)
            else:
                os.environ["ITOPS_DB"] = prev

if __name__ == "__main__":
    unittest.main()
