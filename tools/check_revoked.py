"""Check every stored cert against Apple OCSP: revoked / expired / good.

Reuses the server's ocsp_check (same code the web app runs in background).

Run:  python tools/check_revoked.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import server  # noqa: E402


def main():
    server.load_revocation()
    rows = []
    for meta in server.list_meta(server.CERTS_DIR):
        res = server.ocsp_check(meta)
        name = meta.get("name") or meta.get("id")
        if res["revoked"] is True:
            status = "REVOKED"
        elif res["revoked"] is False:
            status = "GOOD"
        elif res["detail"].startswith("hết hạn"):
            status = "EXPIRED"
        else:
            status = "UNKNOWN"
        rows.append((status, name, res["detail"]))
    order = {"REVOKED": 0, "EXPIRED": 1, "UNKNOWN": 2, "GOOD": 3}
    rows.sort(key=lambda r: (order.get(r[0], 9), r[1]))
    for status, name, detail in rows:
        print(f"{status:8} {name[:52]:52} {detail}")
    counts = {}
    for status, _, _ in rows:
        counts[status] = counts.get(status, 0) + 1
    print("\n", counts)


if __name__ == "__main__":
    main()
