"""CSV exports neutralise spreadsheet formulas (app/csvsafe.py); numbers and ordinary text are unchanged."""
import csv, io, sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from app import csvsafe
csvsafe.install(); csvsafe.install()   # idempotent

def test_formulas_are_neutralised():
    b = io.StringIO(); w = csv.writer(b)
    w.writerow(["=HYPERLINK(\"http://x\",\"y\")", "+cmd|' /C calc'!A0", "@SUM(1)", "-2+3", "\t=1", "plain", "-3.5", "+12", 7, None, "a,b"])
    row = next(csv.reader(io.StringIO(b.getvalue())))
    assert row[0].startswith("'=") and row[1].startswith("'+") and row[2].startswith("'@") and row[3] == "'-2+3" and row[4].startswith("'\t")
    assert row[5] == "plain" and row[6] == "-3.5" and row[7] == "+12" and row[8] == "7" and row[9] == "" and row[10] == "a,b"

def test_dictwriter_and_writerows_are_covered():
    b = io.StringIO(); w = csv.DictWriter(b, fieldnames=["n"]); w.writeheader(); w.writerow({"n": "=1+1"})
    assert "'=1+1" in b.getvalue()
    b = io.StringIO(); w = csv.writer(b, lineterminator="\n"); w.writerows([["=x"], ["y"]])
    assert b.getvalue() == "'=x\ny\n"

if __name__ == "__main__":
    test_formulas_are_neutralised(); test_dictwriter_and_writerows_are_covered(); print("CSVSAFE OK")
