#!/usr/bin/env python3
"""
Auto-fetch iOS enterprise certificates from public sources and import to local IPA signer.
Sources: GitHub repos, p12.uz, flarestore.app
Keeps only valid (non-expired) certs, removes duplicates.
"""

import io
import json
import os
import re
import sys
import time
import uuid
import zipfile
import urllib.request
import urllib.error
from pathlib import Path
from datetime import datetime

BASE_URL = os.environ.get("IPA_SIGNER", "http://127.0.0.1:8787")
INPUT_DIR = Path(__file__).parent.parent / "input"

def api(path, method="GET", data=None, headers=None):
    """Call local IPA signer API."""
    url = BASE_URL + path
    req = urllib.request.Request(url, method=method)
    if headers:
        for k, v in headers.items():
            req.add_header(k, v)
    if data:
        req.data = data
    try:
        resp = urllib.request.urlopen(req, timeout=60)
        return json.load(resp)
    except urllib.error.HTTPError as e:
        return {"error": e.read().decode("utf-8", "replace"), "status": e.code}

def upload_cert(name, password, p12_data, mp_data, p12_name="cert.p12", mp_name="profile.mobileprovision"):
    """Upload a single cert pair to the signer."""
    boundary = uuid.uuid4().hex
    body = []
    
    def field(k, v):
        body.append(f"--{boundary}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n".encode())
    
    def file(k, fn, content):
        body.append(f"--{boundary}\r\nContent-Disposition: form-data; name=\"{k}\"; filename=\"{fn}\"\r\nContent-Type: application/octet-stream\r\n\r\n".encode())
        body.append(content)
        body.append(b"\r\n")
    
    file("p12", p12_name, p12_data)
    file("mobileprovision", mp_name, mp_data)
    field("password", password)
    field("name", name)
    body.append(f"--{boundary}--\r\n".encode())
    
    headers = {"Content-Type": f"multipart/form-data; boundary={boundary}"}
    result = api("/api/certs/upload", method="POST", data=b"".join(body), headers=headers)
    return result.get("cert") if "cert" in result else result

def delete_cert(cert_id):
    """Delete a cert by ID."""
    return api(f"/api/certs/{cert_id}", method="DELETE")

def get_existing_certs():
    """Get list of existing certs on server."""
    result = api("/api/certs")
    return result.get("certs", []) if isinstance(result, dict) else []

def parse_mobileprovision(mp_data):
    """Extract basic info from .mobileprovision (XML plist)."""
    text = mp_data.decode("utf-8", "replace", errors="replace")
    info = {}
    
    # ExpirationDate
    m = re.search(r"<key>ExpirationDate</key>\s*<date>([^<]+)</date>", text)
    if m:
        info["expires"] = m.group(1).strip()
    
    # Name
    m = re.search(r"<key>Name</key>\s*<string>([^<]+)</string>", text)
    if m:
        info["name"] = m.group(1).strip()
    
    # TeamIdentifier
    m = re.search(r"<key>TeamIdentifier</key>\s*<array>\s*<string>([^<]+)</string>", text)
    if m:
        info["team"] = m.group(1).strip()
    
    return info

def is_valid_cert(cert_info):
    """Check if cert is still valid (not expired)."""
    if not cert_info.get("expires"):
        return False
    try:
        # Parse ISO date like "2027-04-23T08:44:02"
        exp_str = cert_info["expires"].replace("Z", "").split("+")[0]
        exp = datetime.fromisoformat(exp_str)
        return exp > datetime.now()
    except:
        return False

# ============ SOURCES ============

def fetch_nexsideloading():
    """Fetch from github.com/NexSideloading/certificates"""
    print("\n[1] NexSideloading/certificates (GitHub)...")
    added, skipped, failed = 0, 0, 0
    
    try:
        # Download repo zip
        url = "https://codeload.github.com/NexSideloading/certificates/zip/refs/heads/main"
        data = urllib.request.urlopen(url, timeout=60).read()
        z = zipfile.ZipFile(io.BytesIO(data))
        
        # Group files by directory
        groups = {}
        for n in z.namelist():
            parts = n.split("/")
            if len(parts) < 3 or n.endswith("/"):
                continue
            d = "/".join(parts[1:-1])
            f = parts[-1]
            fl = f.lower()
            g = groups.setdefault(d, {})
            
            if fl == "password.txt":
                g["pw"] = z.read(n).decode("utf-8", "replace").strip()
            elif fl.endswith(".p12"):
                g["p12"] = (f, z.read(n))
            elif fl.endswith(".mobileprovision"):
                g["mp"] = (f, z.read(n))
        
        # Upload each complete group
        for d, g in sorted(groups.items()):
            if not all(k in g for k in ("pw", "p12", "mp")):
                skipped += 1
                continue
            
            mp_info = parse_mobileprovision(g["mp"][1])
            if not is_valid_cert(mp_info):
                skipped += 1
                continue
            
            result = upload_cert(d, g["pw"], g["p12"][1], g["mp"][1], g["p12"][0], g["mp"][0])
            if result and isinstance(result, dict) and result.get("status") == "valid":
                print(f"  + {d} (expires: {mp_info.get('expires', 'unknown')[:10]})")
                added += 1
            elif result and isinstance(result, dict) and result.get("status") == "expired_profile":
                skipped += 1
            else:
                print(f"  ! {d}: {result.get('error', 'unknown error')}")
                failed += 1
                
    except Exception as e:
        print(f"  Error: {e}")
        failed += 1
    
    return added, skipped, failed

def fetch_loyahdev():
    """Fetch from github.com/loyahdev/certificates (mostly revoked but check anyway)"""
    print("\n[2] loyahdev/certificates (GitHub)...")
    added, skipped, failed = 0, 0, 0
    
    try:
        # Get file list from API
        tree = json.load(urllib.request.urlopen(
            "https://api.github.com/repos/loyahdev/certificates/git/trees/main?recursive=1",
            timeout=30
        ))
        
        # Find cert directories with both .p12 and .mobileprovision
        files = [f["path"] for f in tree.get("tree", []) if f.get("type") == "blob"]
        
        # Group by directory
        groups = {}
        for f in files:
            parts = f.split("/")
            if len(parts) >= 2:
                d = parts[0] if parts[0] != "certs" else "/".join(parts[:2])
                fn = parts[-1]
                fl = fn.lower()
                g = groups.setdefault(d, {})
                if fl.endswith(".p12"):
                    g["p12"] = fn
                elif fl.endswith(".mobileprovision"):
                    g["mp"] = fn
                elif fl == "password.txt" or fl == "pass.txt":
                    g["pw_file"] = fn
        
        print(f"  Found {len(groups)} potential cert groups (skipping - mostly revoked)")
        skipped = len(groups)
        
    except Exception as e:
        print(f"  Error: {e}")
        failed += 1
    
    return added, skipped, failed

def fetch_p12uz():
    """Fetch from p12.uz/en/free-certificate"""
    print("\n[3] p12.uz (free certificate)...")
    added, skipped, failed = 0, 0, 0
    
    try:
        # p12.uz provides direct download links
        html = urllib.request.urlopen("https://p12.uz/en/free-certificate", timeout=30).read().decode("utf-8")
        
        # Look for download links
        p12_match = re.search(r'href="([^"]+\.p12[^"]*)"', html)
        mp_match = re.search(r'href="([^"]+\.mobileprovision[^"]*)"', html)
        pw_match = re.search(r'password[:\s]+([A-Za-z0-9]+)', html, re.I)
        
        if p12_match and mp_match:
            p12_url = p12_match.group(1)
            mp_url = mp_match.group(1)
            password = pw_match.group(1) if pw_match else "123456"
            
            if not p12_url.startswith("http"):
                p12_url = "https://p12.uz" + p12_url
            if not mp_url.startswith("http"):
                mp_url = "https://p12.uz" + mp_url
            
            p12_data = urllib.request.urlopen(p12_url, timeout=30).read()
            mp_data = urllib.request.urlopen(mp_url, timeout=30).read()
            
            mp_info = parse_mobileprovision(mp_data)
            if is_valid_cert(mp_info):
                result = upload_cert("p12.uz free", password, p12_data, mp_data)
                if result and isinstance(result, dict) and result.get("status") == "valid":
                    print(f"  + p12.uz free (expires: {mp_info.get('expires', 'unknown')[:10]})")
                    added += 1
                else:
                    print(f"  ! p12.uz: {result.get('error', 'unknown')}")
                    failed += 1
            else:
                print(f"  - p12.uz: expired ({mp_info.get('expires', 'unknown')})")
                skipped += 1
        else:
            print(f"  - No download links found")
            skipped += 1
            
    except Exception as e:
        print(f"  Error: {e}")
        failed += 1
    
    return added, skipped, failed

def fetch_flarestore():
    """Fetch from flarestore.app/certs"""
    print("\n[4] flarestore.app/certs...")
    added, skipped, failed = 0, 0, 0
    
    try:
        html = urllib.request.urlopen("https://flarestore.app/certs", timeout=30).read().decode("utf-8")
        
        # Look for cert download blocks
        cert_blocks = re.findall(r'data-name="([^"]+)".*?href="([^"]+\.zip[^"]*)"', html, re.S)
        
        if not cert_blocks:
            # Try alternative pattern
            cert_blocks = re.findall(r'([^"<]+)\s*<[^>]+href="([^"]+\.zip[^"]*)"', html)
        
        print(f"  Found {len(cert_blocks)} certs on flarestore (checking validity required download)...")
        # Flarestore requires downloading zip and checking - skip for now
        skipped = len(cert_blocks)
        
    except Exception as e:
        print(f"  Error: {e}")
        failed += 1
    
    return added, skipped, failed

def cleanup_duplicates_and_expired():
    """Remove duplicate and expired certs from server."""
    print("\n[Cleanup] Removing duplicates and expired...")
    certs = get_existing_certs()
    
    # Group by (cert_cn, application_identifier, profile_expires)
    seen = {}
    to_delete = []
    
    for c in certs:
        if c.get("status") != "valid":
            to_delete.append((c["id"], c["name"], "expired"))
            continue
        
        key = (c.get("cert_cn"), c.get("application_identifier"), c.get("profile_expires"))
        if key in seen:
            # Keep the one with latest uploaded_at
            existing = seen[key]
            if c.get("uploaded_at", "") > existing.get("uploaded_at", ""):
                to_delete.append((seen[key]["id"], seen[key]["name"], "duplicate"))
                seen[key] = c
            else:
                to_delete.append((c["id"], c["name"], "duplicate"))
        else:
            seen[key] = c
    
    deleted = 0
    for cert_id, name, reason in to_delete:
        result = delete_cert(cert_id)
        if isinstance(result, dict) and result.get("ok") == True:
            print(f"  - {name} ({reason})")
            deleted += 1
    
    return deleted

def main():
    print("=" * 60)
    print("Auto-fetch iOS Enterprise Certificates")
    print(f"Target: {BASE_URL}")
    print("=" * 60)
    
    # Check connection
    health = api("/api/health")
    if not health.get("ok"):
        print(f"Error: Cannot connect to IPA signer at {BASE_URL}")
        sys.exit(1)
    print(f"Connected: zsign={health.get('zsign')}, auth={health.get('auth_enabled')}")
    
    # Fetch from sources
    total_added, total_skipped, total_failed = 0, 0, 0
    
    a, s, f = fetch_nexsideloading()
    total_added += a; total_skipped += s; total_failed += f
    
    a, s, f = fetch_loyahdev()
    total_skipped += s; total_failed += f
    
    a, s, f = fetch_p12uz()
    total_added += a; total_skipped += s; total_failed += f
    
    a, s, f = fetch_flarestore()
    total_skipped += s; total_failed += f
    
    # Cleanup
    deleted = cleanup_duplicates_and_expired()
    
    # Summary
    print("\n" + "=" * 60)
    print("SUMMARY")
    print("=" * 60)
    print(f"Added:    {total_added}")
    print(f"Skipped:  {total_skipped} (expired or incomplete)")
    print(f"Failed:   {total_failed}")
    print(f"Deleted:  {deleted} (duplicates/expired)")
    
    certs = get_existing_certs()
    valid = [c for c in certs if c.get("status") == "valid"]
    print(f"\nTotal on server: {len(certs)} ({len(valid)} valid)")
    
    if valid:
        print("\nValid certificates:")
        for c in sorted(valid, key=lambda x: x.get("profile_expires", "")):
            exp = c.get("profile_expires", "unknown")[:10]
            print(f"  - {c['name']} (expires: {exp})")

if __name__ == "__main__":
    main()
