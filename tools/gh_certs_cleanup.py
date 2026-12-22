import json, sys, urllib.request, urllib.error
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from gh_certs_repo import api

REPO = "Quoc16022011/ipa-signer"
for path in ("tools/gh_certs_upload.py", "tools/gh_certs_repo.py"):
    url = f"https://api.github.com/repos/{REPO}/contents/{path}"
    code, res = api("GET", url)
    if code != 200:
        print(path, "not present:", code)
        continue
    code, res = api("DELETE", url, {"message": f"Remove {path}", "sha": res["sha"]})
    print(path, code, res.get("commit", {}).get("sha", res.get("message")))
