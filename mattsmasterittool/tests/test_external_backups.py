"""Tests for unified external backup destinations: S3/MinIO/GCS (SigV4), Azure Blob (SharedKey & SAS), and self-backup off-box mirroring."""
from __future__ import annotations
import base64
import hashlib
import http.server
import os
import re
import shutil
import tempfile
import threading
import pytest
from fastapi.testclient import TestClient


class _MockObjectServer:
    def __init__(self):
        self.requests = []
        self.objects = {}
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args): pass

            def do_HEAD(self):
                parent.requests.append(("HEAD", self.path, dict(self.headers)))
                self.send_response(200)
                self.end_headers()

            def do_GET(self):
                parent.requests.append(("GET", self.path, dict(self.headers)))
                self.send_response(200)
                self.end_headers()

            def do_PUT(self):
                n = int(self.headers.get("Content-Length", "0") or "0")
                body = self.rfile.read(n)
                parent.requests.append(("PUT", self.path, dict(self.headers)))
                parent.objects[self.path] = body
                self.send_response(201)
                self.end_headers()

        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.srv.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}"
        self.th = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.th.start()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


def test_s3_and_azure_blob_sinks_and_selfbackup_mirror():
    mock = _MockObjectServer()
    tmp = tempfile.mkdtemp(prefix="mmit-extbk-")
    db_path = os.path.join(tmp, "extbk.db")
    old = {k: os.environ.get(k) for k in ("MMIT_DATA_DIR", "MMIT_DB", "ITOPS_DB", "MMIT_SECRET_KEY")}
    os.environ["MMIT_DATA_DIR"] = tmp
    os.environ["MMIT_DB"] = db_path
    os.environ["ITOPS_DB"] = db_path
    os.environ["MMIT_SECRET_KEY"] = "extbk-test-secret-key-0123456789abcdef"
    try:
        from app import main as M, db as DB, cloud
        from app.p4 import cfgexport, selfbackup

        with TestClient(M.app) as cli:
            with DB.conn() as c:
                c.execute("INSERT OR IGNORE INTO orgs(id, name) VALUES(1, 'Backup Corp')")
                c.execute(
                    "INSERT OR REPLACE INTO users(username, pw_hash, name, email, platform_admin, active, must_change_pw) "
                    "VALUES(?, ?, 'Bk Admin', 'b@example.com', 1, 1, 0)",
                    ("bkadmin", M.hashpw("BkAdmin!2026#9")),
                )

            # 1. SSRF metadata host rejected
            with pytest.raises(ValueError):
                cfgexport.check_http_url("http://169.254.169.254/latest/meta-data")
            with pytest.raises(ValueError):
                cfgexport.check_http_url("http://metadata.google.internal/computeMetadata")

            # 2. S3 / MinIO SigV4 destination
            s3_id = DB.ex(
                "INSERT INTO cfg_export_dests(label,kind,enabled,username,auth,secret_enc,tls_verify,remote_dir,repo_url,branch,base_prefix,created_by,ts) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                ("Local MinIO", "s3", 1, "AKIAEXAMPLE123", "sigv4", cloud.enc({"v": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}), 0, "mmit-backups", mock.url, "us-east-1", "prod", "bkadmin", DB.now()),
            )
            ok, msg = cfgexport.test_dest(s3_id)
            assert ok, msg
            assert "mmit-backups" in msg
            head_req = [r for r in mock.requests if r[0] == "HEAD"][-1]
            assert head_req[2].get("Authorization", "").startswith("AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE123/")
            assert "x-amz-content-sha256" in {k.lower() for k in head_req[2]}

            # 3. Mirror MMIT self-backup directly to S3 destination
            from app.main_p2 import setset
            setset("sb_offbox_dest_id", str(s3_id))
            setset("sb_offbox_prefix", "self-dr")
            bname = selfbackup.make_backup(who="bkadmin", kind="manual")
            s3_key = f"/mmit-backups/prod/self-dr/{bname}"
            assert s3_key in mock.objects
            assert len(mock.objects[s3_key]) > 100
            put_req = [r for r in mock.requests if r[0] == "PUT" and r[1] == s3_key][-1]
            assert put_req[2].get("x-amz-content-sha256") == hashlib.sha256(mock.objects[s3_key]).hexdigest()

            # 4. Azure Blob SharedKey destination
            az_key = base64.b64encode(b"0123456789abcdef0123456789abcdef").decode()
            az_id = DB.ex(
                "INSERT INTO cfg_export_dests(label,kind,enabled,username,auth,secret_enc,tls_verify,remote_dir,repo_url,base_prefix,created_by,ts) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                ("Azure DR Blob", "azure_blob", 1, "devstoreaccount1", "shared_key", cloud.enc({"v": az_key}), 0, "mmit-dr", mock.url, "configs", "bkadmin", DB.now()),
            )
            ok2, msg2 = cfgexport.test_dest(az_id)
            assert ok2, msg2
            assert "mmit-dr" in msg2
            az_get = [r for r in mock.requests if r[0] == "GET" and "restype=container" in r[1]][-1]
            assert az_get[2].get("Authorization", "").startswith("SharedKey devstoreaccount1:")

            res_push = cfgexport.push_file_to_dest(az_id, "self/test.bin", b"hello-azure")
            assert "Azure DR Blob" in res_push
            assert mock.objects.get("/mmit-dr/configs/self/test.bin") == b"hello-azure"
            az_put = [r for r in mock.requests if r[0] == "PUT" and r[1] == "/mmit-dr/configs/self/test.bin"][-1]
            assert az_put[2].get("x-ms-blob-type") == "BlockBlob"

            # 5. Azure Blob SAS destination
            sas_id = DB.ex(
                "INSERT INTO cfg_export_dests(label,kind,enabled,username,auth,secret_enc,tls_verify,remote_dir,repo_url,base_prefix,created_by,ts) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                ("Azure SAS", "azure_blob", 1, "", "sas", cloud.enc({"v": "sv=2021-12-02&sig=TESTSIG"}), 0, "mmit-sas", mock.url, "", "bkadmin", DB.now()),
            )
            ok3, msg3 = cfgexport.test_dest(sas_id)
            assert ok3, msg3

            # 6. Verify web UI pages render cleanly
            r0 = cli.get("/login")
            tok = (re.search(r'name="csrf"\s+value="([^"]+)"', r0.text) or re.search(r'name="csrf_token"\s+value="([^"]+)"', r0.text)).group(1)
            cli.post("/login", data={"csrf": tok, "csrf_token": tok, "username": "bkadmin", "password": "BkAdmin!2026#9"}, follow_redirects=False)
            assert cli.get("/netcfg/exports").status_code == 200
            r_sb = cli.get("/settings/backup")
            assert r_sb.status_code == 200 and "Local MinIO" in r_sb.text and "Azure DR Blob" in r_sb.text
    finally:
        mock.close()
        shutil.rmtree(tmp, ignore_errors=True)
        for k, v in old.items():
            if v is None: os.environ.pop(k, None)
            else: os.environ[k] = v
