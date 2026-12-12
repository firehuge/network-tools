"""Hardware vs OS EOL fields, FortiGate model matching, no invented dates."""
import os, tempfile, unittest, sqlite3
from pathlib import Path

class TestHwOsEol(unittest.TestCase):
    def test_fortigate_61e_aliases_and_tier(self):
        from app.p4 import lifecycle as L
        for model in ("FortiGate-61E", "FG-61E", "FGT61E", "61E"):
            rows = L.lookup_hardware("Fortinet", model)
            eols = [r for r in rows if r["field"] == "eol" and r.get("date")]
            self.assertTrue(eols, f"no hit for {model}: {rows}")
            self.assertEqual(eols[0]["date"], "2026-07-15")
            self.assertIn("third-party", (eols[0].get("source_tier") or "").lower())
            self.assertIn("router-switch.com", eols[0].get("source_url") or "")
        # 40F: match but do not invent a date
        rows = L.lookup_hardware("Fortinet", "FG-40F")
        dated = [r for r in rows if r.get("date")]
        self.assertFalse(dated, dated)
        self.assertTrue(any("not invented" in (r.get("guidance") or r.get("notes") or "").lower() or "not announced" in (r.get("notes") or "").lower() or r.get("source_tier")=="official-unpublished" for r in rows), rows)

    def test_fortigate_serial_when_model_is_family_name(self):
        from app.p4 import lifecycle as L
        # Lab FortiGate on TEST: model is just "FortiGate"; SKU lives in the serial.
        rows = L.lookup_hardware("Fortinet FortiGate", "FortiGate", serial="FGT61ETK18001184", name="Lab Fortigate")
        eols = [r for r in rows if r["field"] == "eol" and r.get("date")]
        self.assertTrue(eols, rows)
        self.assertEqual(eols[0]["date"], "2026-07-15")
        self.assertIn("third-party", (eols[0].get("source_tier") or "").lower())
        # A leftover Fortinet serial must not remap a Palo Alto asset.
        pa = L.lookup_hardware("Palo Alto Networks", "PA-440", serial="FGT61ETK18001184")
        self.assertTrue(any((r.get("match") or "").upper().replace("-", "").startswith("PA") or "PA440" in (r.get("match") or "").upper().replace("-", "") or r.get("date") == "2032-03-21" or (r.get("field")=="eol" and r.get("date") and "palo" in (r.get("source") or "").lower()) for r in pa), pa)
        self.assertFalse(any(r.get("date") == "2026-07-15" for r in pa), pa)
        # Generic name without a SKU or serial must not invent a 61E hit.
        miss = L.lookup_hardware("Fortinet", "FortiGate", name="Lab Fortigate")
        self.assertFalse(any(r.get("date") == "2026-07-15" for r in miss), miss)

    def test_overall_and_virtual(self):
        from app.p4 import lifecycle as L
        phys = {"hw_eol_date": "2026-07-15", "os_eol_date": "2028-01-01", "type": "Firewall"}
        self.assertEqual(L.overall_eol(phys), "2026-07-15")
        virt = {"hw_eol_date": "2026-07-15", "os_eol_date": "2028-01-01", "type": "VM", "is_virtual": 1}
        self.assertEqual(L.overall_eol(virt), "2028-01-01")
        self.assertTrue(L.detect_virtual({"type": "Container"}))
        self.assertTrue(L.detect_virtual({"model": "FortiGate-VM64", "vendor": "Fortinet"}))
        self.assertFalse(L.detect_virtual({"type": "Firewall", "model": "FortiGate-61E"}))

    def test_migrate_does_not_drop_eol_date(self):
        from app import db
        from app.p4 import lifecycle as L
        td = tempfile.mkdtemp(prefix="mmit-eol-")
        path = Path(td) / "itops.db"
        c = sqlite3.connect(path)
        c.executescript("""
        CREATE TABLE assets(id INTEGER PRIMARY KEY, name TEXT, type TEXT, vendor TEXT, model TEXT, os_version TEXT,
          eol_date TEXT);
        CREATE TABLE asset_lifecycle(asset_id INTEGER, org_id INTEGER, scope TEXT, field TEXT, date TEXT, source TEXT, source_url TEXT, checked_at TEXT);
        CREATE TABLE settings(k TEXT PRIMARY KEY, v TEXT);
        INSERT INTO assets(id,name,type,vendor,model,eol_date) VALUES(1,'phys','Firewall','Fortinet','FortiGate-61E','2025-01-01');
        INSERT INTO assets(id,name,type,vendor,model,eol_date) VALUES(2,'vm','VM','VMware','vSphere','2027-06-01');
        """)
        c.commit(); c.close()
        real = db.conn
        real_l = L.conn
        def fake():
            x = sqlite3.connect(path); x.row_factory = sqlite3.Row; return x
        db.conn = L.conn = fake
        try:
            L.migrate()
            c = sqlite3.connect(path); c.row_factory = sqlite3.Row
            p = c.execute("SELECT * FROM assets WHERE id=1").fetchone()
            v = c.execute("SELECT * FROM assets WHERE id=2").fetchone()
            self.assertEqual(p["hw_eol_date"], "2025-01-01")
            self.assertEqual(p["eol_date_migrated"], "ambiguous-hw")
            self.assertTrue(p["eol_date"])  # not deleted
            self.assertEqual(v["os_eol_date"], "2027-06-01")
            self.assertEqual(v["eol_date_migrated"], "ambiguous-os")
            self.assertEqual(int(v["is_virtual"] or 0), 1)
            self.assertIsNone(v["hw_eol_date"] if v["hw_eol_date"] in (None, "") else v["hw_eol_date"] if False else (v["hw_eol_date"] or None))
        finally:
            db.conn = real
            L.conn = real_l

if __name__ == "__main__":
    unittest.main()
