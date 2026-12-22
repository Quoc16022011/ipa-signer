import base64, json, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from gh_certs_repo import api

ZIP = Path(r"C:\Users\sodai\AppData\Local\Temp\opencode\certs.zip")
REPO = "Quoc16022011/ipa-signer-certs"
URL = f"https://api.github.com/repos/{REPO}/contents/certs.zip"

body = {
    "message": "Add cert bundle",
    "content": base64.b64encode(ZIP.read_bytes()).decode(),
}
code, res = api("PUT", URL, body)
if code not in (200, 201):
    # file may already exist -> retry with sha
    c2, existing = api("GET", URL)
    if c2 == 200:
        body["sha"] = existing["sha"]
        code, res = api("PUT", URL, body)
print(code, res.get("content", {}).get("path") or res.get("message"))
