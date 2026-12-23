"""Pull/push the cert bundle (master.key + certs + revocation cache) to a private GitHub repo.

Env: CERT_REPO (owner/repo), CERT_REPO_TOKEN.
Usage: python tools/certs_bundle.py pull|push
"""
import base64
import io
import json
import os
import sys
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
FILE = "certs.zip"


def _api(method, path, body=None):
    repo = os.environ["CERT_REPO"]
    token = os.environ["CERT_REPO_TOKEN"]
    url = f"https://api.github.com/repos/{repo}/contents/{path}"
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers={
        "Authorization": f"token {token}", "Accept": "application/vnd.github+json"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def pull():
    code, meta = _api("GET", FILE)
    if code != 200:
        raise SystemExit(f"download failed: {code} {meta.get('message')}")
    DATA.mkdir(parents=True, exist_ok=True)
    zipfile.ZipFile(io.BytesIO(base64.b64decode(meta["content"]))).extractall(DATA)
    print(f"pulled {FILE} -> data/")


def push():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for p in (DATA / "master.key", DATA / "revocation.json"):
            if p.exists():
                z.write(p, p.name)
        for d in sorted((DATA / "certs").iterdir()):
            if d.is_dir():
                for f in sorted(d.iterdir()):
                    z.write(f, f"certs/{d.name}/{f.name}")
    body = {"message": "Update cert bundle",
            "content": base64.b64encode(buf.getvalue()).decode()}
    code, res = _api("PUT", FILE, body)
    if code in (409, 422):  # file exists -> retry with its sha
        c2, existing = _api("GET", FILE)
        if c2 == 200:
            body["sha"] = existing["sha"]
            code, res = _api("PUT", FILE, body)
    print(f"pushed {FILE}" if code in (200, 201) else f"push failed: {code} {res.get('message')}")


if __name__ == "__main__":
    {"pull": pull, "push": push}[sys.argv[1]]()
