# Installer smoke tests

Run by hand against a disposable host with an unsigned package (git archive of the release folders). Not shipped in the release bundle.

- smoke.py BASE_URL: stdlib driver: first-admin, CSRF refusal, 160-page crawl, security headers, sign-in lockout.
- lin.sh: install.sh --standalone on port 18237 under /opt/mmit-smoke, smoke, uninstall --purge-data (expects /tmp/mmit-smoke.tgz and /tmp/smoke.py).
- ctr.sh podman|docker-sudo: install-container.sh on port 18238, smoke, teardown.
- win.ps1: install-windows.ps1 on port 18080 under C:\mmit-smoke, smoke with the installed venv python, uninstall.
