"""Restore data/certs + master.key from a private GitHub repo on cold start.

Env: CERT_REPO=owner/repo, CERT_REPO_TOKEN=github token with read access.
No-op when data/certs already has entries or env is missing.
"""
import base64
import io
import json
import os
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"


def main():
    repo = os.environ.get("CERT_REPO", "")
    token = os.environ.get("CERT_REPO_TOKEN", "")
    if not repo or not token:
        return
    certs = DATA / "certs"
    if certs.exists() and any(certs.iterdir()):
        print("restore: certs already present, skip")
        return
    # Use raw media type to bypass GitHub Contents API 1 MB base64 limit (supports up to 100 MB)
    req = urllib.request.Request(
        f"https://api.github.com/repos/{repo}/contents/certs.zip",
        headers={"Authorization": f"token {token}", "Accept": "application/vnd.github.raw"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            raw = r.read()
        print(f"restore: downloaded {len(raw)} bytes from {repo}")
        DATA.mkdir(parents=True, exist_ok=True)
        data_root = DATA.resolve()
        z = zipfile.ZipFile(io.BytesIO(raw))
        names = z.namelist()
        for info in z.infolist():
            dest = (data_root / info.filename).resolve()
            if not str(dest).startswith(str(data_root) + os.sep) and dest != data_root:
                print(f"restore: skip unsafe zip entry {info.filename}")
                continue
            z.extract(info, data_root)
        print(f"restore: extracted {len(names)} entries; data now has: {sorted(os.listdir(DATA))}")
        print(f"restore: {len(list((DATA / 'certs').iterdir())) if (DATA / 'certs').exists() else 0} certs from {repo}")
    except Exception as e:
        print(f"restore: failed ({e!r}) - starting with empty certs")


if __name__ == "__main__":
    main()
