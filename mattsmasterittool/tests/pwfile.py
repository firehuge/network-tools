"""Read seeded passwords from the isolate's initial_admin_password.txt (each seeded user has its own)."""
import os, re
def _text():
    return open(os.environ.get("MMIT_PWFILE") or os.path.join(os.path.dirname(__file__), "..", "data", "initial_admin_password.txt")).read()
def pw_for(user="admin"):
    t = _text()
    m = re.search(r"^" + re.escape(user) + r" password: (\S+)", t, re.M)
    return m.group(1) if m else re.search(r"password: (\S+)", t).group(1)
