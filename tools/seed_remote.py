"""Seed certs from local data/certs to a remote IPA-signer instance.

Usage: python tools/seed_remote.py https://your-app.onrender.com
Reads local encrypted passwords via server.dec_pw (needs data/master.key).
"""
import json
import os
import sys
import urllib.request
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import server  # noqa: E402

BASE = sys.argv[1].rstrip("/") if len(sys.argv) > 1 else "http://127.0.0.1:8787"
ADMIN_TOKEN = os.environ.get("ADMIN_TOKEN", "")


def upload(name, pw, p12, mp):
    boundary = uuid.uuid4().hex
    body = b""

    def text_field(k, v):
        nonlocal body
        body += (f"--{boundary}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n").encode()

    def file_field(k, fn, data):
        nonlocal body
        body += (f"--{boundary}\r\nContent-Disposition: form-data; name=\"{k}\"; filename=\"{fn}\"\r\n"
                 "Content-Type: application/octet-stream\r\n\r\n").encode() + data + b"\r\n"

    text_field("name", name)
    text_field("password", pw)
    file_field("p12", "cert.p12", p12)
    file_field("mobileprovision", "cert.mobileprovision", mp)
    body += f"--{boundary}--\r\n".encode()
    headers = {"Content-Type": f"multipart/form-data; boundary={boundary}"}
    if ADMIN_TOKEN:
        headers["X-Admin-Token"] = ADMIN_TOKEN
    req = urllib.request.Request(BASE + "/api/certs/upload", data=body, method="POST", headers=headers)
    with urllib.request.urlopen(req, timeout=120) as r:
        return json.load(r)


ok = fail = 0
for d in sorted(server.CERTS_DIR.iterdir()):
    if not d.is_dir():
        continue
    try:
        meta = json.loads((d / "meta.json").read_text(encoding="utf-8"))
        pw = server.dec_pw(meta["password_enc"])
        res = upload(meta.get("name", d.name), pw,
                     (d / "cert.p12").read_bytes(), (d / "cert.mobileprovision").read_bytes())
        print(f"OK  {meta.get('name', d.name)} -> {res.get('cert', {}).get('id', '?')}")
        ok += 1
    except Exception as e:
        print(f"FAIL {d.name}: {e}")
        fail += 1
print(f"\nUploaded {ok}, failed {fail} -> {BASE}")
