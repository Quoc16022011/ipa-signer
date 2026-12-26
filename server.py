#!/usr/bin/env python3
"""IPA Signer self-hosted (Windows-friendly, stdlib HTTP server + zsign.exe).

- Upload IPA / .p12 + .mobileprovision (+password, encrypted at rest).
- Sign with zsign (open-source), generate manifest.plist, OTA install via itms-services://.
- No passwords hardcoded. State lives in ./data (git-ignored).
Run:  python server.py --host 127.0.0.1 --port 8787
"""
import argparse, hashlib, hmac, html as html_mod, json, logging, logging.handlers, os, queue, re, shutil, ssl, struct, subprocess, sys, threading, time, uuid, zipfile
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse, parse_qs, quote

ROOT = Path(__file__).resolve().parent
DATA = ROOT / "data"
APPS_DIR, CERTS_DIR, SIGNED_DIR, WORK_DIR = DATA / "apps", DATA / "certs", DATA / "signed", DATA / "work"
# bản đã ký chỉ sống tạm để cài: tự xoá sau TTL (mặc định 15 phút, đổi bằng biến môi trường SIGNED_TTL)
SIGNED_TTL = int(os.environ.get("SIGNED_TTL", "900"))
# IPA gốc người dùng tải lên tự xoá sau APP_TTL giây (mặc định 24 giờ, 0 = giữ mãi)
APP_TTL = int(os.environ.get("APP_TTL", "86400"))

# log xoay vòng nhỏ gọn: mặc định 512 KB × 3 bản cũ (~2 MB) — đủ để xem khi user báo lỗi
LOG_DIR = ROOT / "logs"
log = logging.getLogger("ipa-signer")

def setup_logging():
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    fmt = logging.Formatter("%(asctime)s %(levelname)s %(message)s", "%Y-%m-%d %H:%M:%S")
    fh = logging.handlers.RotatingFileHandler(
        LOG_DIR / "server.log",
        maxBytes=int(os.environ.get("LOG_MAX_KB", "512")) * 1024,
        backupCount=int(os.environ.get("LOG_BACKUPS", "3")),
        encoding="utf-8")
    fh.setFormatter(fmt)
    sh = logging.StreamHandler()
    sh.setFormatter(fmt)
    log.setLevel(os.environ.get("LOG_LEVEL", "INFO"))
    log.addHandler(fh)
    log.addHandler(sh)
    log.propagate = False


def purge_signed():
    removed = False
    cutoff = time.time() - SIGNED_TTL
    for d in SIGNED_DIR.glob("*"):
        try:
            if d.is_dir() and d.stat().st_mtime < cutoff:
                shutil.rmtree(d, ignore_errors=True)
                removed = True
        except OSError:
            pass
    # icon/tweak tải lên mà phiên ký bị bỏ dở (job đã tự xoá trong finally)
    tmp_cutoff = time.time() - max(SIGNED_TTL, 3600)
    for pat in ("icon-*", "tweak-*"):
        for p in WORK_DIR.glob(pat):
            try:
                if p.is_file() and p.stat().st_mtime < tmp_cutoff:
                    p.unlink()
            except OSError:
                pass
    if APP_TTL > 0:
        for d in APPS_DIR.glob("*"):
            try:
                if d.is_dir() and d.stat().st_mtime < time.time() - APP_TTL and (read_meta(APPS_DIR, d.name) or {}).get("owner"):
                    shutil.rmtree(d, ignore_errors=True)
                    removed = True
            except OSError:
                pass
    if removed:
        bump_meta_cache()


CERT_PURGE_EVERY = 6 * 3600  # dọn cert hết hạn/trùng mỗi 6 giờ (và 1 lần lúc khởi động)

def _cert_expiry(meta: dict):
    """Hạn sớm nhất giữa profile.expiration và cert.not_after; None nếu không đọc được."""
    stamps = []
    for raw in (meta.get("profile", {}).get("expiration"), meta.get("cert", {}).get("not_after")):
        try:
            dt = datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
            if dt.tzinfo is None: dt = dt.replace(tzinfo=timezone.utc)
            stamps.append(dt)
        except Exception: pass
    return min(stamps) if stamps else None

def purge_expired_and_dup_certs():
    """Xoá cert đã hết hạn và cert trùng hệt (cùng cn + application_identifier + hạn profile), giữ bản mới nhất."""
    if not CERTS_DIR.exists(): return 0, 0
    now = datetime.now(timezone.utc)
    expired = dups = 0
    groups: dict = {}
    for meta in list_meta(CERTS_DIR):
        _id = meta.get("id") or ""
        if not valid_id(_id): continue
        exp = _cert_expiry(meta)
        if exp and exp < now:
            if delete_entity(CERTS_DIR, _id): expired += 1
            continue
        key = (meta.get("cert", {}).get("cn") or "",
               meta.get("profile", {}).get("application_identifier") or "",
               meta.get("profile", {}).get("expiration") or "",
               meta.get("owner") or "")
        groups.setdefault(key, []).append(meta)
    for group in groups.values():
        if len(group) < 2: continue
        group.sort(key=lambda m: (m.get("uploaded_at") or "", m.get("id") or ""), reverse=True)
        for old in group[1:]:
            if delete_entity(CERTS_DIR, old.get("id") or ""): dups += 1
    if expired or dups:
        log.info("cert purge: xoá %d cert hết hạn, %d cert trùng", expired, dups)
    return expired, dups

def _purge_loop():
    last_cert_purge = 0.0
    while True:
        purge_signed()
        if time.time() - last_cert_purge >= CERT_PURGE_EVERY:
            try: purge_expired_and_dup_certs()
            except Exception: log.exception("cert purge lỗi")
            last_cert_purge = time.time()
        time.sleep(max(5, min(60, SIGNED_TTL)))
INPUT_DIR = ROOT / "input"
# ZSIGN native per-OS: env ZSIGN_PATH overrides; Linux/macOS -> zsign, Windows -> zsign.exe
_ZSIGN_NAME = "zsign.exe" if os.name == "nt" else "zsign"
ZSIGN = Path(os.environ.get("ZSIGN_PATH", str(ROOT / "tools" / "zsign" / _ZSIGN_NAME)))
ZSIGN_LEVEL = os.environ.get("ZSIGN_LEVEL", "1")
def resolve_zsign() -> Path | None:
    if ZSIGN.exists():
        return ZSIGN
    found = shutil.which("zsign")
    return Path(found) if found else None

STATIC_IDX = ROOT / "static" / "index.html"
CONFIG_PATH = DATA / "config.json"
MASTER_KEY_PATH = DATA / "master.key"
MAX_BODY = int(os.environ.get("MAX_BODY_MB", "400")) * 1024 * 1024  # default 400 MB upload cap (safe for Render Free)
MAX_CONCURRENT_SIGNS = max(1, int(os.environ.get("MAX_CONCURRENT_SIGNS", "4")))
MAX_JOBS_KEPT = 100
SIGN_SEM = threading.Semaphore(MAX_CONCURRENT_SIGNS)
SIGN_QUEUE: list = []  # jid đang chờ ký; bảo vệ bằng JOBS_LOCK
# không bao giờ chờ vô hạn: zsign treo hay hàng đợi kẹt đều phải kết thúc bằng lỗi rõ ràng
SIGN_TIMEOUT = max(30, int(os.environ.get("SIGN_TIMEOUT", "1800")))          # zsign chạy tối đa 30 phút
SIGN_QUEUE_TIMEOUT = max(10, int(os.environ.get("SIGN_QUEUE_TIMEOUT", "900")))  # chờ slot ký tối đa 15 phút
ID_RE = re.compile(r"^[0-9a-f]{32}$")
ICON_MAX = 5 * 1024 * 1024  # 5 MB cho icon app tuỳ chỉnh
TWEAK_MAX = 100 * 1024 * 1024  # 100 MB cho tweak .dylib/.deb

def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()

# ---------------------------------------------------------------- crypto/store
_fernet = None
def fernet():
    global _fernet
    if _fernet is None:
        from cryptography.fernet import Fernet
        if MASTER_KEY_PATH.exists():
            key = MASTER_KEY_PATH.read_bytes().strip()
        else:
            key = Fernet.generate_key()
            MASTER_KEY_PATH.write_bytes(key)
            try: os.chmod(MASTER_KEY_PATH, 0o600)
            except OSError: pass
        _fernet = Fernet(key)
    return _fernet

def enc_pw(pw: str) -> str:
    return fernet().encrypt(pw.encode()).decode()

def dec_pw(token: str) -> str:
    return fernet().decrypt(token.encode()).decode()

def load_config() -> dict:
    cfg = {
        "base_url": "",
        "admin_token": "",
        "discord_url": os.environ.get("DISCORD_URL", "https://discord.com/users/1507631783938752622"),
        "telegram_url": os.environ.get("TELEGRAM_URL", "https://t.me/domodd"),
    }
    if CONFIG_PATH.exists():
        try: cfg.update(json.loads(CONFIG_PATH.read_text(encoding="utf-8")))
        except Exception: pass
    # env variables take precedence over config.json (best for Render/Docker)
    if os.environ.get("BASE_URL"):
        cfg["base_url"] = os.environ["BASE_URL"].strip().rstrip("/")
    if os.environ.get("ADMIN_TOKEN"):
        cfg["admin_token"] = os.environ["ADMIN_TOKEN"].strip()
    if os.environ.get("DISCORD_URL"):
        cfg["discord_url"] = os.environ["DISCORD_URL"].strip()
    if os.environ.get("TELEGRAM_URL"):
        cfg["telegram_url"] = os.environ["TELEGRAM_URL"].strip()
    return cfg

def save_config(cfg: dict):
    CONFIG_PATH.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")

def now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")

def valid_id(s: str) -> bool:
    return bool(ID_RE.match(s or ""))

# --- RAM cache nhẹ cho metadata (invalidate khi có ghi/xóa) ---
_META_VER = 0
_APPS_CACHE = None
_CERTS_CACHE = None
_SIGNED_CACHE = None

def bump_meta_cache():
    global _META_VER
    _META_VER += 1

def get_apps_cached():
    global _APPS_CACHE
    if _APPS_CACHE is None or _APPS_CACHE[0] != _META_VER:
        _APPS_CACHE = (_META_VER, list_meta(APPS_DIR))
    return _APPS_CACHE[1]

def get_certs_cached():
    global _CERTS_CACHE
    if _CERTS_CACHE is None or _CERTS_CACHE[0] != _META_VER:
        _CERTS_CACHE = (_META_VER, list_meta(CERTS_DIR))
    return _CERTS_CACHE[1]

def get_signed_cached():
    global _SIGNED_CACHE
    if _SIGNED_CACHE is None or _SIGNED_CACHE[0] != _META_VER:
        _SIGNED_CACHE = (_META_VER, list_meta(SIGNED_DIR))
    return _SIGNED_CACHE[1]

def store_meta(kind_dir: Path, _id: str, meta: dict):
    d = kind_dir / _id
    d.mkdir(parents=True, exist_ok=True)
    (d / "meta.json").write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")
    bump_meta_cache()

def read_meta(kind_dir: Path, _id: str):
    p = kind_dir / _id / "meta.json"
    if not p.exists(): return None
    try: return json.loads(p.read_text(encoding="utf-8"))
    except Exception: return None

def list_meta(kind_dir: Path):
    out = []
    if kind_dir.exists():
        for d in sorted(kind_dir.iterdir(), key=lambda p: p.stat().st_mtime, reverse=True):
            if d.is_dir():
                m = read_meta(kind_dir, d.name)
                if m: out.append(m)
    return out

def delete_entity(kind_dir: Path, _id: str):
    if not valid_id(_id): return False
    d = kind_dir / _id
    if d.exists():
        shutil.rmtree(d, ignore_errors=True)
        bump_meta_cache()
        return True
    return False

# ---------------------------------------------------------------- IPA parsing
CPU_NAMES = {12: "armv7", 0x0100000c: "arm64"}
def macho_archs(f) -> list:
    """f: binary file-like starting at 0. Returns arch names."""
    head = f.read(8192)
    if len(head) < 4: return []
    magic_be = struct.unpack(">I", head[:4])[0]
    archs = []
    if magic_be in (0xCAFEBABE, 0xCAFEBABF):  # fat
        n = struct.unpack(">I", head[4:8])[0]
        off = 8
        for _ in range(n):
            if off + 20 > len(head): break
            cpu, sub = struct.unpack(">II", head[off:off + 8])
            name = CPU_NAMES.get(cpu, f"cpu{cpu:#x}")
            if cpu == 0x0100000c and sub == 2: name = "arm64e"
            archs.append(name)
            off += 20
    elif magic_be in (0xFEEDFACE, 0xFEEDFACF, 0xCEFAEDFE, 0xCFFAEDFE):  # thin (either endian)
        le = head[:4] in (b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe")
        cpu = struct.unpack("<I" if le else ">I", head[4:8])[0]
        sub = struct.unpack("<I" if le else ">I", head[8:12])[0]
        name = CPU_NAMES.get(cpu, f"cpu{cpu:#x}")
        if cpu == 0x0100000c and sub == 2: name = "arm64e"
        archs.append(name)
    return archs

def icon_entries(info: dict):
    """CFBundlePrimaryIcon của iPhone/iPad; bỏ qua giá trị sai kiểu trong Info.plist."""
    for keyset in ("CFBundleIcons", "CFBundleIcons~ipad"):
        icons = info.get(keyset)
        prim = icons.get("CFBundlePrimaryIcon") if isinstance(icons, dict) else None
        if isinstance(prim, dict):
            files = prim.get("CFBundleIconFiles")
            yield [str(f) for f in files] if isinstance(files, list) else [], str(prim.get("CFBundleIconName") or "")

def parse_ipa(path: Path) -> dict:
    """Return metadata (+ icon bytes info). Raises ValueError with VN message."""
    import plistlib
    if not zipfile.is_zipfile(path):
        raise ValueError("File không phải IPA (zip) hợp lệ.")
    z = zipfile.ZipFile(path)
    names = z.namelist()
    app_dirs = sorted({n.split("/")[1] for n in names
                       if n.startswith("Payload/") and n.count("/") >= 2 and n.split("/")[1].endswith(".app")})
    if not app_dirs:
        raise ValueError("IPA không có Payload/*.app (app lừa đảo/không phải IPA iOS?).")
    err = None
    for app in app_dirs:
        p = f"Payload/{app}/Info.plist"
        if p not in names:
            err = f"{app} thiếu Info.plist."; continue
        try:
            info = plistlib.loads(z.read(p))
        except Exception as e:
            err = f"Info.plist lỗi: {e}"; continue
        if not isinstance(info, dict) or "CFBundleIdentifier" not in info:
            err = f"{app} Info.plist thiếu CFBundleIdentifier."; continue
        root = f"Payload/{app}/"
        exe_name = info.get("CFBundleExecutable", "")
        exe_path = root + exe_name
        archs = []
        if exe_name and exe_path in names:
            with z.open(exe_path) as fh:
                archs = macho_archs(fh)
        # icon: từ CFBundleIcons, hoặc AppIcon*.png lớn nhất ở root app
        icon_name = None
        cand_names = []
        for files, _name in icon_entries(info):
            cand_names += files
        root_files = [n for n in names if n.startswith(root) and "/" not in n[len(root):] and n.lower().endswith(".png")]
        for base in cand_names:
            hits = [n for n in root_files if Path(n).stem.startswith(base)]
            if hits: icon_name = sorted(hits, key=lambda n: -z.getinfo(n).file_size)[0]; break
        if not icon_name:
            icons = [n for n in root_files if "appicon" in Path(n).name.lower()]
            if icons: icon_name = sorted(icons, key=lambda n: -z.getinfo(n).file_size)[0]
        meta = {
            "id": uuid.uuid4().hex,
            "app_dir_name": app,
            "name": info.get("CFBundleDisplayName") or info.get("CFBundleName") or app[:-4],
            "bundle_name": info.get("CFBundleName") or "",
            "bundle_id": info.get("CFBundleIdentifier", ""),
            "version": str(info.get("CFBundleShortVersionString", "")),
            "build": str(info.get("CFBundleVersion", "")),
            "min_os": str(info.get("MinimumOSVersion", "")),
            "executable": exe_name,
            "archs": archs,
            "has_embedded_provision": (root + "embedded.mobileprovision") in names,
            "file_size": path.stat().st_size,
            "sha256": sha256_file(path),
            "uploaded_at": now_iso(),
            "_icon_name": icon_name,
        }
        return meta, z
    raise ValueError(err or "IPA không đọc được Info.plist.")

def import_app_path(src: Path, filename: str) -> dict:
    # src đã là file IPA/ZIP trên cùng ổ đĩa; tính sha256 trong lúc lưu đã xong,
    # chỉ còn parse_ipa + move file.
    z = None
    try:
        meta, z = parse_ipa(src)
        icon_name = meta.pop("_icon_name", None)
        icon_bytes = None
        if icon_name:
            try: icon_bytes = z.read(icon_name)
            except Exception: pass
        z.close(); z = None
        store_meta(APPS_DIR, meta["id"], meta)
        dest = APPS_DIR / meta["id"]
        dest.mkdir(parents=True, exist_ok=True)
        try:
            os.replace(src, dest / "app.ipa")
        except OSError:
            shutil.move(str(src), str(dest / "app.ipa"))
        if icon_bytes:
            (dest / "icon.png").write_bytes(icon_bytes)
        return meta
    finally:
        if z is not None:
            try: z.close()
            except Exception: pass
        try:
            if src.exists(): src.unlink()
        except OSError: pass

def import_app_bytes(data: bytes, filename: str) -> dict:
    tmp = WORK_DIR / f"up-{uuid.uuid4().hex}.ipa"
    tmp.parent.mkdir(parents=True, exist_ok=True)
    tmp.write_bytes(data)
    return import_app_path(tmp, filename)

# ---------------------------------------------------------------- app icon
PNG_MAGIC = b"\x89PNG\r\n\x1a\n"

def png_icon_bytes(data: bytes) -> bytes:
    """PNG giữ nguyên; JPEG/WebP chuyển sang PNG nếu có Pillow, ngược lại báo lỗi rõ."""
    if not data:
        raise ValueError("File icon rỗng.")
    if data.startswith(PNG_MAGIC):
        return data
    try:
        from PIL import Image
    except ImportError:
        raise ValueError("Máy chủ chưa cài Pillow: chỉ nhận icon PNG (JPEG/WebP cần Pillow).")
    import io
    try:
        im = Image.open(io.BytesIO(data))
        im.load()
        out = io.BytesIO()
        im.convert("RGBA").save(out, format="PNG")
        return out.getvalue()
    except Exception:
        raise ValueError("File icon không đọc được (chỉ nhận PNG/JPEG/WebP).")

def replace_app_icons(ipa_path: Path, icon_png: bytes) -> int:
    """Ghi đè các PNG icon ở gốc Payload/*.app (theo CFBundleIcons / AppIcon*) bằng icon_png.

    Sửa trực tiếp ipa_path (ghi file tạm rồi thay thế). Trả về số file icon đã thay.
    """
    import plistlib
    zin = zipfile.ZipFile(ipa_path)
    tmp = ipa_path.with_name(ipa_path.name + ".icons")
    try:
        infos = zin.infolist()
        names = [i.filename for i in infos]
        app_dirs = sorted({n.split("/")[1] for n in names
                           if n.startswith("Payload/") and n.count("/") >= 2 and n.split("/")[1].endswith(".app")})
        targets = set()
        for app in app_dirs:
            root = f"Payload/{app}/"
            p = root + "Info.plist"
            if p not in names:
                continue
            try:
                info = plistlib.loads(zin.read(p))
            except Exception:
                continue
            bases = []
            for files, name in icon_entries(info):
                bases += files
                if name:
                    bases.append(name)
            bases = [str(b).removesuffix(".png") for b in bases]
            for n in names:
                if not n.startswith(root) or "/" in n[len(root):] or not n.lower().endswith(".png"):
                    continue
                stem = Path(n).stem
                if stem.lower().startswith("appicon") or any(stem == b or stem.startswith(b) for b in bases):
                    targets.add(n)
        if not targets:
            return 0
        with zipfile.ZipFile(tmp, "w") as zout:
            for i in infos:
                zout.writestr(i, icon_png if i.filename in targets else zin.read(i.filename))
    finally:
        zin.close()
    os.replace(tmp, ipa_path)
    return len(targets)

def prepare_ipa_for_sign(src: Path, dst: Path, remove_extensions: bool = False, file_sharing: bool = False):
    """Chuẩn bị IPA nguồn trước khi ký: có thể bỏ PlugIns/Extensions và bật File Sharing.

    Khi không cần sửa gì thì chỉ copy; ngược lại ghi lại zip giữ nguyên thứ tự entry.
    """
    if not (remove_extensions or file_sharing):
        shutil.copy2(src, dst)
        return
    import plistlib
    with zipfile.ZipFile(src) as zin:
        app_dirs = sorted({n.split("/")[1] for n in zin.namelist()
                           if n.startswith("Payload/") and n.count("/") >= 2 and n.split("/")[1].endswith(".app")})
        with zipfile.ZipFile(dst, "w") as zout:
            for info in zin.infolist():
                n = info.filename
                if remove_extensions and any(n.startswith(f"Payload/{a}/PlugIns/") or
                                             n.startswith(f"Payload/{a}/Extensions/") for a in app_dirs):
                    continue
                data = zin.read(n)
                if file_sharing and any(n == f"Payload/{a}/Info.plist" for a in app_dirs):
                    try:
                        pl = plistlib.loads(data)
                        pl["UIFileSharingEnabled"] = True
                        pl["LSSupportsOpeningDocumentsInPlace"] = True
                        data = plistlib.dumps(pl, fmt=plistlib.FMT_XML)
                    except Exception:
                        pass  # Info.plist lạ: giữ nguyên thay vì làm hỏng IPA
                zout.writestr(info, data)

# ---------------------------------------------------------------- cert parsing
def cert_info(cert) -> dict:
    from cryptography.hazmat.primitives.serialization import Encoding
    def attr(oid):
        try:
            v = cert.subject.get_attributes_for_oid(oid)
            return v[0].value if v else ""
        except Exception: return ""
    from cryptography.x509.oid import NameOID
    def _dt(v):
        # cryptography >=42: *_utc; older: naive
        return v.astimezone(timezone.utc) if getattr(v, "tzinfo", None) else v.replace(tzinfo=timezone.utc)
    nb = getattr(cert, "not_valid_before_utc", None) or _dt(cert.not_valid_before)
    na = getattr(cert, "not_valid_after_utc", None) or _dt(cert.not_valid_after)
    return {
        "cn": attr(NameOID.COMMON_NAME),
        "ou": attr(NameOID.ORGANIZATIONAL_UNIT_NAME),
        "o": attr(NameOID.ORGANIZATION_NAME),
        "serial": hex(cert.serial_number),
        "issuer_cn": (lambda: (lambda a: a[0].value if a else "")(cert.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)))(),
        "not_before": nb.isoformat(), "not_after": na.isoformat(),
        "sha256_der": hashlib.sha256(cert.public_bytes(Encoding.DER)).hexdigest(),
    }

def parse_mobileprovision(data: bytes) -> dict:
    import plistlib
    s = data.find(b"<?xml"); e = data.rfind(b"</plist>")
    if s < 0 or e < 0:
        raise ValueError("File mobileprovision không chứa plist XML hợp lệ.")
    try:
        d = plistlib.loads(data[s:e + 8])
    except Exception as ex:
        raise ValueError(f"mobileprovision plist lỗi: {ex}")
    ent = d.get("Entitlements") or {}
    app_identifier = str(ent.get("application-identifier", ""))
    fixed_bundle = None; prefix = ""
    if "." in app_identifier:
        prefix, suffix = app_identifier.split(".", 1)
        if suffix and suffix != "*" and not suffix.endswith(".*"):
            fixed_bundle = suffix
    exp = d.get("ExpirationDate")
    return {
        "profile_name": d.get("Name", ""),
        "uuid": d.get("UUID", ""),
        "team_identifier": (d.get("TeamIdentifier") or [""])[0],
        "team_name": d.get("TeamName", ""),
        "app_id_name": d.get("AppIDName", ""),
        "application_identifier": app_identifier,
        "app_id_prefix": prefix,
        "fixed_bundle_id": fixed_bundle,
        "entitlements": {k: v for k, v in ent.items()},
        "expiration": exp.isoformat() if hasattr(exp, "isoformat") else str(exp or ""),
        "creation": (d["CreationDate"].isoformat() if hasattr(d.get("CreationDate"), "isoformat") else str(d.get("CreationDate", ""))),
        "provisions_all_devices": bool(d.get("ProvisionsAllDevices")),
        "provisioned_devices_count": len(d.get("ProvisionedDevices") or []),
        "developer_cert_der_sha256": [hashlib.sha256(c).hexdigest() for c in (d.get("DeveloperCertificates") or [])],
    }

def load_p12(p12_bytes: bytes, password: str):
    from cryptography.hazmat.primitives.serialization.pkcs12 import load_key_and_certificates
    from cryptography.hazmat.backends import default_backend
    try:
        return load_key_and_certificates(p12_bytes, password.encode(), default_backend())
    except TypeError:
        return load_key_and_certificates(p12_bytes, password.encode())

def import_cert_bytes(p12_bytes: bytes, mp_bytes: bytes, password: str, name: str, owner: str = "") -> dict:
    if not password:
        raise ValueError("Thiếu mật khẩu .p12.")
    try:
        key, cert, _extra = load_p12(p12_bytes, password)
    except Exception:
        raise ValueError("Không giải mã được .p12 bằng mật khẩu đã nhập (sai mật khẩu hoặc file hỏng).")
    if cert is None:
        raise ValueError(".p12 không chứa chứng chỉ ký (signing certificate).")
    if key is None:
        raise ValueError(".p12 không chứa khóa riêng.")
    prof = parse_mobileprovision(mp_bytes)
    ci = cert_info(cert)
    matches_profile = ci["sha256_der"] in prof["developer_cert_der_sha256"]
    if prof["developer_cert_der_sha256"] and not matches_profile:
        raise ValueError("Chứng chỉ trong .p12 KHÔNG khớp với DeveloperCertificates trong mobileprovision (sai cặp cert/profile).")
    _id = uuid.uuid4().hex
    meta = {
        "id": _id,
        "name": name or ci["cn"] or prof["profile_name"] or "Cert",
        "cert": ci, "profile": prof,
        "matches_profile": matches_profile,
        "password_enc": enc_pw(password),
        "uploaded_at": now_iso(),
        "p12_size": len(p12_bytes), "mp_size": len(mp_bytes),
        "status": cert_status(prof, ci),
        "owner": owner,
    }
    store_meta(CERTS_DIR, _id, meta)
    dest = CERTS_DIR / _id
    (dest / "cert.p12").write_bytes(p12_bytes)
    (dest / "cert.mobileprovision").write_bytes(mp_bytes)
    threading.Thread(target=check_revocation, args=(meta,), daemon=True).start()
    return public_cert(meta)

def cert_status(prof: dict, ci: dict) -> str:
    try:
        exp = datetime.fromisoformat((prof.get("expiration") or "").replace("Z", "+00:00"))
        if exp.tzinfo is None: exp = exp.replace(tzinfo=timezone.utc)
        if exp < datetime.now(timezone.utc): return "expired_profile"
    except Exception: pass
    try:
        exp = datetime.fromisoformat((ci.get("not_after") or "").replace("Z", "+00:00"))
        if exp.tzinfo is None: exp = exp.replace(tzinfo=timezone.utc)
        if exp < datetime.now(timezone.utc): return "expired_cert"
    except Exception: pass
    return "valid"

def public_cert(meta: dict) -> dict:
    m = {k: v for k, v in meta.items() if k not in ("password_enc", "owner")}
    # gọn cho UI: thêm trường phẳng
    m["cert_cn"] = meta.get("cert", {}).get("cn", "")
    m["cert_expires"] = meta.get("cert", {}).get("not_after", "")
    m["profile_expires"] = meta.get("profile", {}).get("expiration", "")
    m["fixed_bundle_id"] = meta.get("profile", {}).get("fixed_bundle_id")
    m["application_identifier"] = meta.get("profile", {}).get("application_identifier", "")
    m["profile_name"] = meta.get("profile", {}).get("profile_name", "")
    m["team"] = meta.get("profile", {}).get("team_identifier", "")
    m["status"] = meta.get("status", "")
    rev = REVOCATION.get(meta.get("id", "")) or {}
    m["revoked"] = rev.get("revoked")          # True / False / None (chưa rõ)
    m["revocation_detail"] = rev.get("detail", "")
    return m

# ---------------------------------------------------------------- revocation (Apple OCSP)
REVOCATION_PATH = DATA / "revocation.json"
REVOCATION: dict = {}

def _issuer_der(url: str) -> bytes:
    import urllib.request
    cache = WORK_DIR / "issuers"
    cache.mkdir(parents=True, exist_ok=True)
    p = cache / (hashlib.sha256(url.encode("utf-8")).hexdigest()[:24] + ".der")
    if p.exists():
        return p.read_bytes()
    with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "ipa-signer"}), timeout=20) as r:
        der = r.read()
    p.write_bytes(der)
    return der

def ocsp_check(meta: dict) -> dict:
    """Hỏi OCSP của Apple: cert còn hạn / đã bị thu hồi chưa."""
    import urllib.request
    from cryptography import x509
    from cryptography.hazmat.backends import default_backend
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.x509 import ocsp
    now = datetime.now(timezone.utc)
    out = {"revoked": None, "detail": "", "checked_at": now_iso()}
    try:
        exp = datetime.fromisoformat((meta.get("cert", {}).get("not_after") or "").replace("Z", "+00:00"))
        if exp.tzinfo is None: exp = exp.replace(tzinfo=timezone.utc)
        if exp < now:
            return {**out, "detail": f"Hết hạn {exp:%d/%m/%Y}"}
        pw = dec_pw(meta["password_enc"])
        _, cert, _ = load_p12((CERTS_DIR / meta["id"] / "cert.p12").read_bytes(), pw)
        ocsp_url = ca_url = ""
        for ad in cert.extensions.get_extension_for_class(x509.AuthorityInformationAccess).value:
            if ad.access_method == x509.AuthorityInformationAccessOID.OCSP:
                ocsp_url = ad.access_location.value
            elif ad.access_method == x509.AuthorityInformationAccessOID.CA_ISSUERS:
                ca_url = ad.access_location.value
        if not ocsp_url or not ca_url:
            return {**out, "detail": "thiếu OCSP/CA URL"}
        issuer = x509.load_der_x509_certificate(_issuer_der(ca_url), default_backend())
        req = ocsp.OCSPRequestBuilder().add_certificate(cert, issuer, hashes.SHA1()).build()
        http_req = urllib.request.Request(
            ocsp_url, data=req.public_bytes(serialization.Encoding.DER),
            headers={"Content-Type": "application/ocsp-request", "User-Agent": "ipa-signer"})
        with urllib.request.urlopen(http_req, timeout=30) as r:
            resp = ocsp.load_der_ocsp_response(r.read())
        st = resp.certificate_status.name
        if st == "REVOKED":
            when = getattr(resp, "revocation_time_utc", None) or getattr(resp, "revocation_time", None)
            return {**out, "revoked": True, "detail": f"Thu hồi {when:%d/%m/%Y}" if when else "Đã thu hồi"}
        if st == "GOOD":
            return {**out, "revoked": False}
        return {**out, "detail": st.lower()}
    except Exception as e:
        return {**out, "detail": f"lỗi kiểm tra: {e.__class__.__name__}"}

def load_revocation():
    global REVOCATION
    try:
        REVOCATION = json.loads(REVOCATION_PATH.read_text(encoding="utf-8")) or {}
    except (OSError, ValueError):
        REVOCATION = {}

def save_revocation():
    try:
        tmp = REVOCATION_PATH.with_suffix(".tmp")
        tmp.write_text(json.dumps(REVOCATION, ensure_ascii=False, indent=1), encoding="utf-8")
        tmp.replace(REVOCATION_PATH)
    except OSError:
        pass

REVOCATION_LOCK = threading.Lock()

def check_revocation(meta: dict):
    res = None
    for attempt in range(2):
        res = ocsp_check(meta)
        if res.get("revoked") is not None:
            break
        time.sleep(1)
    with REVOCATION_LOCK:
        prev = REVOCATION.get(meta["id"]) or {}
        if prev.get("revoked") is not None and res.get("revoked") is None:
            res = {**prev, "checked_at": res.get("checked_at", now_iso())}
        REVOCATION[meta["id"]] = res
        save_revocation()
    print(f"revocation: {meta.get('name', meta['id'])[:40]} -> "
          f"{'REVOKED' if res['revoked'] else 'GOOD' if res['revoked'] is False else '?'} {res['detail']}")

def refresh_revocation():
    """Chạy nền lúc khởi động: cập nhật trạng thái thu hồi cho mọi cert (background thread)."""
    for meta in list_meta(CERTS_DIR):
        check_revocation(meta)


# ---------------------------------------------------------------- signing
JOBS: dict = {}
JOBS_LOCK = threading.Lock()

def set_job(jid, **kw):
    with JOBS_LOCK:
        J = JOBS.setdefault(jid, {"id": jid, "status": "running", "progress": 0, "log": [], "started_at": now_iso()})
        J.update(kw)
        if len(JOBS) > MAX_JOBS_KEPT:
            done_ids = [k for k, v in JOBS.items() if v.get("status") != "running"]
            for old_id in done_ids[:len(JOBS) - MAX_JOBS_KEPT]:
                JOBS.pop(old_id, None)

def job_percent(line: str, cur: int) -> int:
    l = line.lower()
    for kw, val in [("unzip", 12), ("signfile", 55), ("signfolder", 72), ("archiving", 88), ("done", 100), ("success", 70)]:
        if kw in l: return max(cur, val)
    return cur

def build_entitlements(cert_meta: dict, bundle_id: str) -> dict:
    import copy
    ent = copy.deepcopy(cert_meta.get("profile", {}).get("entitlements") or {})
    prefix = cert_meta.get("profile", {}).get("app_id_prefix") or ""
    team = (ent.get("com.apple.developer.team-identifier")
            or cert_meta.get("profile", {}).get("team_identifier") or "")
    # profile cố định AppID: giữ nguyên quyền của profile, Bundle ID của app được phép khác
    if prefix and bundle_id and not cert_meta.get("profile", {}).get("fixed_bundle_id"):
        ent["application-identifier"] = f"{prefix}.{bundle_id}"
    if team:
        ent["com.apple.developer.team-identifier"] = team
    # keychain-access-groups giữ nguyên theo profile (đã gồm prefix.* nếu có)
    return ent

def friendly_sign_error(msg: str) -> str:
    """Dịch lỗi zsign/upload thường gặp sang câu tiếng Việt ngắn, dễ hiểu."""
    m = (msg or "").lower()
    rules = [
        (("mac verify", "wrong password", "invalid password", "bad decrypt", "pkcs12", "mật khẩu"),
         "Mật khẩu .p12 không đúng hoặc file chứng chỉ hỏng. Kiểm tra lại mật khẩu rồi thử lại."),
        (("encrypted", "encryption", "fairplay", "cryptid"),
         "IPA bị mã hoá (bản App Store) hoặc hỏng nên không ký được. Hãy dùng IPA đã giải mã."),
        (("no space", "disk full", "enospc"),
         "Máy chủ hết dung lượng lưu trữ. Xoá bớt IPA/bản đã ký cũ rồi thử lại."),
        (("bundle identifier", "bundle id", "invalid bundle", "app id"),
         "Bundle ID không hợp lệ hoặc không khớp chứng chỉ. Kiểm tra lại Bundle ID và cert."),
        (("unzip", "bad zip", "not a zip", "corrupt"),
         "File IPA hỏng hoặc không giải nén được. Hãy upload lại file IPA khác."),
        (("exec format", "cannot execute", "permission denied"),
         "Binary zsign lỗi hoặc sai nền tảng. Cài lại zsign đúng bản cho máy chủ."),
        (("not found", "no such file"),
         "Thiếu file cần thiết trong IPA hoặc trên máy chủ. Thử upload lại IPA."),
    ]
    for keys, friendly in rules:
        if any(k in m for k in keys):
            return friendly
    return ""

def run_sign_job(jid: str, app_id: str, cert_id: str, bundle_id: str, app_name: str, bundle_version: str,
                 cleanup: bool = False, ephemeral_cert: bool = False, icon_id: str | None = None,
                 tweak_id: str | None = None, remove_extensions: bool = False, file_sharing: bool = False):
    import plistlib
    work = WORK_DIR / jid
    acquired = False
    try:
        set_job(jid, status="running", progress=3, log=["Đang chờ hàng đợi ký…"])
        log.info("sign %s bắt đầu app=%s cert=%s bundle=%s", jid, app_id, cert_id, bundle_id)
        if not SIGN_SEM.acquire(timeout=SIGN_QUEUE_TIMEOUT):
            raise RuntimeError(f"Máy chủ ký đang bận quá lâu (quá {SIGN_QUEUE_TIMEOUT}s chờ). Thử lại sau ít phút.")
        acquired = True
        with JOBS_LOCK:
            if jid in SIGN_QUEUE: SIGN_QUEUE.remove(jid)
        app_meta = read_meta(APPS_DIR, app_id)
        cert_meta = read_meta(CERTS_DIR, cert_id)
        if not app_meta: raise ValueError("Không tìm thấy IPA.")
        if not cert_meta: raise ValueError("Không tìm thấy chứng chỉ.")
        zsign_bin = resolve_zsign()
        if not zsign_bin:
            hint = "chạy install.ps1 để tải zsign." if os.name == "nt" else "kiểm tra ZSIGN_PATH hoặc cài zsign native."
            raise ValueError(f"Thiếu binary zsign ({ZSIGN}) — {hint}")
        fixed = cert_meta.get("profile", {}).get("fixed_bundle_id")
        if fixed and bundle_id != fixed:
            log.warning("sign %s: bundle %s khác AppID gốc %s của profile", jid, bundle_id, fixed)
        if not bundle_id:
            bundle_id = app_meta.get("bundle_id", "")
        password = dec_pw(cert_meta["password_enc"])
        cert_dir = CERTS_DIR / cert_id
        app_dir = APPS_DIR / app_id
        work.mkdir(parents=True, exist_ok=True)
        # chuẩn bị IPA nguồn: thay icon, bỏ Extensions/PlugIns, bật File Sharing
        sign_src = app_dir / "app.ipa"
        icon_png = None
        icon_note = None
        tweak_path = None
        if tweak_id:
            if not valid_id(tweak_id):
                raise ValueError("tweakId không hợp lệ.")
            found = sorted(WORK_DIR.glob(f"tweak-{tweak_id}.*"))
            if not found:
                raise ValueError("Tweak tải lên không còn trên máy chủ, hãy tải lại tweak.")
            tweak_path = found[0]
        if icon_id:
            if not valid_id(icon_id):
                raise ValueError("iconId không hợp lệ.")
            icon_path = WORK_DIR / f"icon-{icon_id}.png"
            if not icon_path.exists():
                raise ValueError("Icon tải lên không còn trên máy chủ, hãy tải lại icon.")
            icon_png = icon_path.read_bytes()
        if icon_id or remove_extensions or file_sharing:
            src_ipa = work / "src.ipa"
            prepare_ipa_for_sign(sign_src, src_ipa, remove_extensions=remove_extensions, file_sharing=file_sharing)
            sign_src = src_ipa
            if icon_id:
                n_icons = replace_app_icons(src_ipa, icon_png)
                icon_note = f"Đã thay {n_icons} file icon trong app."
        ent_path = work / "entitlements.plist"
        ent_path.write_bytes(plistlib.dumps(build_entitlements(cert_meta, bundle_id), fmt=plistlib.FMT_XML))
        out_ipa = work / "signed.ipa"
        zt = work / "zsign_tmp"; zt.mkdir(exist_ok=True)
        cmd = [str(zsign_bin), "-k", str(cert_dir / "cert.p12"), "-m", str(cert_dir / "cert.mobileprovision"),
               "-p", password, "-b", bundle_id, "-e", str(ent_path), "-t", str(zt),
               "-o", str(out_ipa), "-z", ZSIGN_LEVEL, str(sign_src)]
        if app_name and app_name.strip():
            cmd[1:1] = ["-n", app_name.strip()]
        if bundle_version and bundle_version.strip():
            cmd[1:1] = ["-r", bundle_version.strip()]
        if tweak_path:
            cmd[-1:-1] = ["-l", str(tweak_path)]
        set_job(jid, status="running", progress=5, app_id=app_id, cert_id=cert_id,
                bundle_id=bundle_id, title=app_name or app_meta.get("name"),
                log=(JOBS.get(jid, {}).get("log", []) + ([icon_note] if icon_note else [])))
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                text=True, errors="replace", bufsize=1)
        pct = 5
        out_q: "queue.Queue[str | None]" = queue.Queue()

        def _reader():
            try:
                for line in proc.stdout:
                    out_q.put(line)
            except Exception:
                pass
            finally:
                out_q.put(None)

        _t = threading.Thread(target=_reader, daemon=True)
        _t.start()
        buf = []
        last_flush = time.time()
        last_pct = pct

        def _flush_buf():
            nonlocal buf, last_flush
            if buf:
                with JOBS_LOCK:
                    for l in buf:
                        JOBS[jid]["log"].append(l)
                    if len(JOBS[jid]["log"]) > 300: JOBS[jid]["log"] = JOBS[jid]["log"][-300:]
            buf = []
            last_flush = time.time()

        try:
            while True:
                line = out_q.get(timeout=SIGN_TIMEOUT)
                if line is None:
                    break
                line = line.rstrip("\n")
                if password and password in line: line = line.replace(password, "***")
                buf.append(line)
                pct = job_percent(line, pct)
                if pct != last_pct or time.time() - last_flush >= 0.15:
                    _flush_buf()
                    last_pct = pct
            _flush_buf()
        except queue.Empty:
            proc.kill()
            try: proc.wait(timeout=10)
            except Exception: pass
            raise RuntimeError("zsign không phản hồi (hết thời gian chờ đợi đầu ra).")
        rc = proc.wait(timeout=10)
        if rc != 0 or not out_ipa.exists():
            tail = " ".join(JOBS.get(jid, {}).get("log", [])[-8:])[-400:]
            raise RuntimeError(f"zsign thất bại (mã {rc}). {tail}".strip())
        # dùng metadata của IPA nguồn (app_meta) — zsign không đổi meta trừ bundle/version/name nếu được truyền
        sid = uuid.uuid4().hex
        dest = SIGNED_DIR / sid; dest.mkdir(parents=True, exist_ok=True)
        file_size = out_ipa.stat().st_size
        sha = sha256_file(out_ipa)
        try:
            os.replace(out_ipa, dest / "app.ipa")
        except OSError:
            shutil.move(str(out_ipa), str(dest / "app.ipa"))
        icon_data = icon_png
        if icon_data is None:
            src_icon = app_dir / "icon.png"
            if src_icon.exists():
                try: icon_data = src_icon.read_bytes()
                except Exception: pass
        if icon_data:
            (dest / "icon.png").write_bytes(icon_data)
        rec = {
            "id": sid,
            "title": app_name.strip() if app_name and app_name.strip() else app_meta.get("name"),
            "bundle_id": bundle_id or app_meta.get("bundle_id", ""),
            "version": app_meta.get("version", ""),
            "build": app_meta.get("build", ""),
            "source_app_id": app_id, "cert_id": cert_id,
            "owner": app_meta.get("owner", ""),
            "cert_cn": cert_meta.get("cert", {}).get("cn", ""),
            "profile_name": cert_meta.get("profile", {}).get("profile_name", ""),
            "file_size": file_size,
            "sha256": sha,
            "signed_at": now_iso(),
            "source_bundle_id": app_meta.get("bundle_id", ""),
        }
        store_meta(SIGNED_DIR, sid, rec)
        # không xoá chéo bản đã ký của người khác; _purge_loop() sẽ tự dọn theo SIGNED_TTL
        set_job(jid, status="done", progress=100, signed_id=sid, result=rec,
                log=(JOBS.get(jid, {}).get("log", []) + ["Ký xong. Sẵn sàng cài đặt."]))
        log.info("sign %s xong -> %s", jid, sid)
    except Exception as e:
        log.exception("sign %s thất bại app=%s cert=%s", jid, app_id, cert_id)
        err_msg = friendly_sign_error(str(e)) or str(e)
        set_job(jid, status="error", progress=JOBS.get(jid, {}).get("progress", 0),
                error=err_msg, log=(JOBS.get(jid, {}).get("log", []) + [f"LỖI: {err_msg}"]))
    finally:
        with JOBS_LOCK:
            if jid in SIGN_QUEUE: SIGN_QUEUE.remove(jid)
        if acquired:
            SIGN_SEM.release()
        # luôn dọn IPA nguồn / cert tạm kể cả khi ký thất bại
        # Chỉ dọn work (thư mục tạm) + ephemeral cert
        # BUG FIX: không xoá APPS_DIR / app_id nữa — IPA nguồn nên tồn tại để các phiên khác upload ký lại
        if icon_id and valid_id(icon_id):
            try: (WORK_DIR / f"icon-{icon_id}.png").unlink()
            except OSError: pass
        if tweak_id and valid_id(tweak_id):
            for p in WORK_DIR.glob(f"tweak-{tweak_id}.*"):
                try: p.unlink()
                except OSError: pass
        shutil.rmtree(work, ignore_errors=True)
        # cert tự nhập (có owner) chỉ dùng cho lần ký này; cert chung không bao giờ bị xoá ở đây
        if ephemeral_cert and (read_meta(CERTS_DIR, cert_id) or {}).get("owner"):
            delete_entity(CERTS_DIR, cert_id)

def manifest_for(rec: dict, base: str) -> bytes:
    import plistlib
    base = base.rstrip("/")
    assets = [{"kind": "software-package", "url": f"{base}/files/{rec['id']}/app.ipa"}]
    assets.append({"kind": "display-image", "url": f"{base}/files/{rec['id']}/icon.png",
                   "needs-shine": False})
    assets.append({"kind": "full-size-image", "url": f"{base}/files/{rec['id']}/icon.png",
                   "needs-shine": False})
    doc = {"items": [{"assets": assets, "metadata": {
        "bundle-identifier": rec.get("bundle_id", ""),
        "bundle-version": rec.get("version", ""),
        "kind": "software",
        "title": rec.get("title") or "App",
    }}]}
    return plistlib.dumps(doc, fmt=plistlib.FMT_XML)

# ---------------------------------------------------------------- multipart
def parse_multipart(body: bytes, content_type: str):
    m = re.search(r'boundary=(?:"([^"]+)"|([^;\s]+))', content_type or "")
    if not m: raise ValueError("Thiếu multipart boundary.")
    boundary = (m.group(1) or m.group(2)).strip().encode()
    delim = b"--" + boundary
    parts = {}
    files = {}
    for chunk in body.split(delim):
        if not chunk or chunk in (b"--", b"--\r\n", b"\r\n"): continue
        if chunk.startswith(b"\r\n"): chunk = chunk[2:]
        if chunk.endswith(b"\r\n"): chunk = chunk[:-2]
        if chunk == b"--": continue
        head, sep, data = chunk.partition(b"\r\n\r\n")
        if not sep: continue
        headers = head.decode("utf-8", "replace")
        name_m = re.search(r'name="([^"]+)"', headers)
        if not name_m: continue
        name = name_m.group(1)
        file_m = re.search(r'filename="([^"]*)"', headers)
        if file_m and file_m.group(1):
            files[name] = (file_m.group(1), data)
        else:
            parts[name] = data.decode("utf-8", "replace")
    return parts, files

def stream_multipart_file(rfile, length: int, content_type: str, fields: tuple, dest: Path):
    """Đọc multipart theo khúc, ghi file của field trong `fields` vào dest. Trả về tên file hoặc None."""
    m = re.search(r'boundary=(?:"([^"]+)"|([^;\s]+))', content_type or "")
    if not m: raise ValueError("Thiếu multipart boundary.")
    delim = b"\r\n--" + (m.group(1) or m.group(2)).strip().encode()
    buf = bytearray(b"\r\n")
    left = length

    def fill():
        nonlocal left
        chunk = rfile.read(min(65536, left)) if left else b""
        if not chunk: raise ValueError("Dữ liệu tải lên bị thiếu, hãy thử lại.")
        left -= len(chunk)
        buf.extend(chunk)

    def until(token: bytes, out=None, limit: int = 0):
        while True:
            i = buf.find(token)
            if i >= 0:
                if out: out.write(buf[:i])
                head = bytes(buf[:i]) if limit else b""
                del buf[:i + len(token)]
                return head
            keep = len(token) - 1
            if limit:
                if len(buf) > limit: raise ValueError("Dữ liệu multipart không hợp lệ.")
            elif len(buf) > keep:
                if out: out.write(buf[:-keep])
                del buf[:-keep]
            fill()

    found = None
    until(delim)
    while True:
        while len(buf) < 2: fill()
        if buf[:2] == b"--": break
        headers = until(b"\r\n\r\n", limit=65536).decode("utf-8", "replace")
        name_m = re.search(r'\bname="([^"]+)"', headers)
        file_m = re.search(r'filename="([^"]*)"', headers)
        if not found and name_m and name_m.group(1) in fields and file_m and file_m.group(1):
            with open(dest, "wb") as out:
                until(delim, out)
            found = file_m.group(1)
        else:
            until(delim)
    while left:
        buf.clear(); fill()
    return found

# ---------------------------------------------------------------- seed from ./input
def seed_from_input():
    try:
        if list_meta(APPS_DIR):
            pass
        else:
            for p in sorted(INPUT_DIR.glob("*.ipa")):
                try:
                    import_app_bytes(p.read_bytes(), p.name)
                    print(f"[seed] Đã nhập IPA: {p.name}")
                    break
                except Exception as e:
                    print(f"[seed] Bỏ qua {p.name}: {e}")
        if not list_meta(CERTS_DIR):
            for zp in sorted(INPUT_DIR.glob("*.zip")):
                try:
                    z = zipfile.ZipFile(zp)
                    names = z.namelist()
                    p12n = next((n for n in names if n.lower().endswith(".p12")), None)
                    mpn = next((n for n in names if n.lower().endswith(".mobileprovision")), None)
                    if not (p12n and mpn): continue
                    # thử mật khẩu trong các file .txt của zip
                    cands = []
                    for n in names:
                        if n.lower().endswith(".txt"):
                            txt = z.read(n).decode("utf-8-sig", "replace")
                            cands += re.findall(r"[：:]\s*(\S+)", txt)
                            cands += [ln.strip() for ln in txt.splitlines() if ln.strip()]
                    seen = []
                    for c in cands:
                        if c not in seen: seen.append(c)
                    p12b, mpb = z.read(p12n), z.read(mpn)
                    imp = None
                    for c in seen:
                        try:
                            imp = import_cert_bytes(p12b, mpb, c, zp.stem); break
                        except Exception: continue
                    if imp:
                        print(f"[seed] Đã nhập chứng chỉ từ {zp.name}")
                    break
                except Exception as e:
                    print(f"[seed] Bỏ qua {zp.name}: {e}")
    except Exception as e:
        print(f"[seed] lỗi: {e}")

# ---------------------------------------------------------------- HTTP
class Handler(BaseHTTPRequestHandler):
    server_version = "IPASigner/1.0"
    protocol_version = "HTTP/1.1"

    # ---------- helpers
    def log_message(self, fmt, *args):  # gọn log console
        sys.stderr.write("[%s] %s\n" % (self.log_date_time_string(), fmt % args))

    def send_bytes(self, code, body: bytes, ctype="application/json", extra=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.discard_body()
        for k, v in (extra or {}).items(): self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def discard_body(self):
        """Trả lời mà chưa đọc body (bị từ chối): đọc bỏ hoặc đóng kết nối, để request sau không bị lẫn dữ liệu."""
        if getattr(self, "_body_read", True): return
        self._body_read = True
        try: n = int(self.headers.get("Content-Length") or 0)
        except ValueError: n = -1
        if 0 <= n <= MAX_BODY + 32 * 1024 * 1024:
            while n > 0:
                chunk = self.rfile.read(min(65536, n))
                if not chunk: break
                n -= len(chunk)
        else:
            self.send_header("Connection", "close")

    def send_json(self, code, obj):
        self.send_bytes(code, json.dumps(obj, ensure_ascii=False).encode(), "application/json")

    def send_file(self, fpath: Path, ctype="application/octet-stream"):
        """Stream file theo khúc 64KB, đóng kết nối sau khi xong (ổn định hơn qua tunnel)."""
        try:
            size = fpath.stat().st_size
        except OSError:
            return self.send_json(404, {"error": "File không tồn tại."})
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(size))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True
        if self.command == "HEAD":
            return
        with open(fpath, "rb") as f:
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                self.wfile.write(chunk)
        try:
            self.wfile.flush()
        except OSError:
            pass

    def body_length(self) -> int:
        raw_len = self.headers.get("Content-Length") or "0"
        try:
            n = int(raw_len)
        except ValueError:
            raise ValueError("Content-Length không hợp lệ.")
        if n < 0:
            raise ValueError("Content-Length không hợp lệ.")
        if n > MAX_BODY:
            raise ValueError(f"File quá lớn (giới hạn {MAX_BODY // (1024 * 1024)} MB).")
        return n

    def read_body(self) -> bytes:
        n = self.body_length()
        self._body_read = True
        return self.rfile.read(n) if n else b""

    def is_local_client(self) -> bool:
        ip = self.client_address[0] if self.client_address else ""
        return ip in ("127.0.0.1", "::1") and not self.headers.get("X-Forwarded-For")

    def base_url(self) -> str:
        cfg = load_config()
        if cfg.get("base_url"): return cfg["base_url"].rstrip("/")
        proto = self.headers.get("X-Forwarded-Proto") or ("https" if isinstance(self.connection, ssl.SSLSocket) else "http")
        host = self.headers.get("Host") or "127.0.0.1:8787"
        return f"{proto}://{host}"

    def authed(self) -> bool:
        token = load_config().get("admin_token", "")
        if not token: return True
        got = self.headers.get("X-Admin-Token") or ""
        return hmac.compare_digest(got, token)

    def sid(self) -> str:
        """ID ẩn danh theo trình duyệt (cookie HttpOnly) để cô lập IPA giữa các phiên."""
        if not getattr(self, "_sid", None):
            m = re.search(r"(?:^|;\s*)sid=([0-9a-f]{32})", self.headers.get("Cookie") or "")
            self._sid = m.group(1) if m else uuid.uuid4().hex
            if not m:
                self._new_sid = self._sid
        return self._sid

    def end_headers(self):
        sid = getattr(self, "_new_sid", None)
        if sid:
            self.send_header("Set-Cookie", f"sid={sid}; Path=/; Max-Age=31536000; HttpOnly; SameSite=Lax")
            self._new_sid = None
        super().end_headers()

    def is_admin(self) -> bool:
        """localhost hoặc admin token đúng; chưa đặt token thì người ngoài không bao giờ là admin."""
        if self.is_local_client(): return True
        return bool(load_config().get("admin_token")) and self.authed()

    def require_admin(self) -> bool:
        if self.is_admin(): return True
        self.send_json(401, {"error": "Cần admin token.", "needToken": True})
        return False

    def cert_allowed(self, meta) -> bool:
        """Cert không có owner là cert chung của web; cert người dùng tự tải lên chỉ chủ của nó thấy."""
        if not meta: return False
        return not meta.get("owner") or self.is_admin() or meta["owner"] == self.sid()

    def new_cert_owner(self) -> str:
        return "" if self.is_admin() else self.sid()

    def app_allowed(self, meta) -> bool:
        """IPA chỉ thuộc về phiên đã upload; localhost và admin token hợp lệ xem được tất cả."""
        if not meta: return False
        if self.is_local_client(): return True
        if load_config().get("admin_token") and self.authed(): return True
        return meta.get("owner") == self.sid()

    def require_auth(self):
        """True nếu được phép upload/ký."""
        if self.authed(): return True
        self.send_json(401, {"error": "Cần admin token (nhập ở mục Cài đặt).", "needToken": True})
        return False

    def read_json(self) -> dict:
        try: obj = json.loads(self.read_body().decode("utf-8") or "{}")
        except json.JSONDecodeError: obj = None
        if not isinstance(obj, dict): raise ValueError("Dữ liệu gửi lên không hợp lệ.")
        return obj

    # ---------- routing
    def do_GET(self): self.route()
    def do_POST(self): self.route()
    def do_DELETE(self): self.route()
    def do_HEAD(self): self.route()

    def route(self):
        u = urlparse(self.path)
        path = u.path
        method = "GET" if self.command == "HEAD" else self.command
        self._sid = self._new_sid = None
        self._body_read = False
        try:
            # các trang HTML phụ (độc lập, mở được cả bằng file://)
            if method == "GET" and path in ("/dns-test", "/install-list"):
                p = ROOT / "static" / (path.strip("/") + ".html")
                if p.exists():
                    return self.send_bytes(200, p.read_bytes(), "text/html; charset=utf-8")
                return self.send_json(404, {"error": f"Thiếu static{path}.html"})
            if method in ("GET", "HEAD") and path == "/robots.txt":
                body = b"User-agent: *\nDisallow: /api/\n\nSitemap: https://domod.qd.je/sitemap.xml\n"
                return self.send_bytes(200, body, "text/plain; charset=utf-8")
            if method in ("GET", "HEAD") and path == "/sitemap.xml":
                body = (b'<?xml version="1.0" encoding="UTF-8"?>\n'
                        b'<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
                        b'<url><loc>https://domod.qd.je/</loc></url></urlset>\n')
                return self.send_bytes(200, body, "application/xml; charset=utf-8")
            if method in ("GET", "HEAD") and path == "/favicon.svg":
                body = (b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 48 48">'
                        b'<rect width="48" height="48" rx="11" fill="#fff"/>'
                        b'<path fill="#090909" d="M14 11h9c9 0 14 5 14 13s-5 13-14 13h-9zm7 6v14h2c5 0 7-2.500 7-7s-2-7-7-7z"/></svg>')
                return self.send_bytes(200, body, "image/svg+xml")
            # trang chủ
            if method == "GET" and path == "/":
                if STATIC_IDX.exists():
                    return self.send_bytes(200, STATIC_IDX.read_bytes(), "text/html; charset=utf-8")
                return self.send_bytes(200, b"<h1>IPA Signer</h1>", "text/html")
            # QR donate tĩnh
            if method == "GET" and path == "/donate-qr.jpg":
                fpath = ROOT / "static" / "donate-qr.jpg"
                if fpath.exists():
                    return self.send_bytes(200, fpath.read_bytes(), "image/jpeg")
                return self.send_json(404, {"error": "File không tồn tại."})
            # nguồn gốc bản build (zip) — chỉ bật khi ENABLE_SOURCE_ZIP=1
            if method == "GET" and path == "/source.zip":
                if os.environ.get("ENABLE_SOURCE_ZIP") != "1":
                    return self.send_json(404, {"error": "Không có đường dẫn này."})
                fpath = ROOT / "DoDo-ipa-source.zip"
                if fpath.exists():
                    return self.send_file(fpath, "application/zip")
                return self.send_json(404, {"error": "File không tồn tại."})
            # trang cài đặt trên iPhone
            m = re.match(r"^/install/([0-9a-f]{32})$", path)
            if method == "GET" and m:
                rec = read_meta(SIGNED_DIR, m.group(1))
                if not rec:
                    expired = """<!DOCTYPE html><html lang="vi"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Link đã hết hạn</title><style>
body{margin:0;font-family:-apple-system,system-ui;background:#080808;color:#fff;display:flex;min-height:100vh;align-items:center;justify-content:center}
.card{text-align:center;padding:28px 24px;max-width:360px;background:#141414;border:1px solid #303030;border-radius:16px}
a.btn{display:block;margin-top:18px;background:#fff;color:#000;text-decoration:none;font-weight:700;font-size:17px;padding:14px;border-radius:12px}
.small{color:#a3a3a3;font-size:13px;margin-top:10px;line-height:1.5}</style></head><body><div class="card">
<h2>Link đã hết hạn</h2>
<div class="small">Bản IPA đã ký chỉ được giữ trên máy chủ 15 phút để cài, sau đó tự xoá. Hãy quay lại trang ký để tạo bản mới.</div>
<a class="btn" href="/">Về trang ký IPA</a>
</div></body></html>"""
                    return self.send_bytes(404, expired.encode(), "text/html; charset=utf-8")
                base = self.base_url()
                manifest = f"{base}/files/{rec['id']}/manifest.plist"
                itms = "itms-services://?action=download-manifest&url=" + quote(manifest, safe="")
                title = html_mod.escape(rec.get("title") or "App")
                bid = html_mod.escape(rec.get("bundle_id") or "")
                ver = html_mod.escape(rec.get("version") or "")
                html = f"""<!DOCTYPE html><html lang="vi"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Cài đặt {title}</title><style>
body{{margin:0;font-family:-apple-system,system-ui;background:#080808;color:#fff;display:flex;min-height:100vh;align-items:center;justify-content:center}}
.card{{text-align:center;padding:28px 24px;max-width:360px;background:#141414;border:1px solid #303030;border-radius:16px}} img{{width:96px;height:96px;border-radius:22px;border:1px solid #303030}}
a.btn{{display:block;margin-top:18px;background:#fff;color:#000;text-decoration:none;font-weight:700;font-size:17px;padding:14px;border-radius:12px}}
.back{{display:inline-block;margin-top:16px;color:#a3a3a3;font-size:14px;text-decoration:none;border-bottom:1px solid #303030}}
.small{{color:#a3a3a3;font-size:13px;margin-top:10px;line-height:1.5}}</style></head><body><div class="card">
<img src="/files/{rec['id']}/icon.png" alt=""><h2>{title}</h2>
<div class="small">{bid}<br>Phiên bản {ver}</div>
<a class="btn" href="{itms}">Cài đặt</a>
<div class="small">Không hiện hộp thoại cài? Mở link này bằng Safari (không dùng trình duyệt trong app). Sau khi cài xong, vào Cài đặt &gt; Cài đặt chung &gt; VPN &amp; Quản lý thiết bị để tin cậy chứng chỉ rồi mở app.<br><br>Link này chỉ sống 15 phút kể từ lúc ký, sau đó tự hết hạn.</div>
<a class="back" href="/">← Về trang ký IPA</a>
</div></body></html>"""
                return self.send_bytes(200, html.encode(), "text/html; charset=utf-8")
            # file công khai cho OTA
            m = re.match(r"^/files/([0-9a-f]{32})/(app\.ipa|manifest\.plist|icon\.png)$", path)
            if method == "GET" and m:
                sid, fname = m.group(1), m.group(2)
                rec = read_meta(SIGNED_DIR, sid)
                if not rec: return self.send_json(404, {"error": "Không tìm thấy bản đã ký."})
                if fname == "manifest.plist":
                    return self.send_bytes(200, manifest_for(rec, self.base_url()), "application/xml; charset=utf-8")
                fpath = SIGNED_DIR / sid / fname
                if not fpath.exists():
                    if fname == "icon.png":
                        # icon dự phòng 1x1 trong suốt thay vì 404 (iOS vẫn cài được)
                        return self.send_bytes(200, BLANK_PNG, "image/png")
                    return self.send_json(404, {"error": "File không tồn tại."})
                ctype = "application/octet-stream" if fname.endswith(".ipa") else "image/png"
                return self.send_file(fpath, ctype)
            # profile DNS (.mobileconfig) để cài trên iPhone
            if method == "GET" and path == "/dns.mobileconfig":
                fpath = ROOT / "dns.mobileconfig"
                if fpath.exists():
                    return self.send_bytes(200, fpath.read_bytes(), "application/x-apple-aspen-config")
                return self.send_json(404, {"error": "File không tồn tại."})
            # icon app gốc
            m = re.match(r"^/api/apps/([0-9a-f]{32})/icon\.png$", path)
            if method == "GET" and m:
                fpath = APPS_DIR / m.group(1) / "icon.png"
                if fpath.exists(): return self.send_bytes(200, fpath.read_bytes(), "image/png")
                return self.send_bytes(200, BLANK_PNG, "image/png")
            # API GET
            if method == "GET" and path == "/api/logs":
                if not self.require_admin(): return
                fpath = LOG_DIR / "server.log"
                if not fpath.exists():
                    return self.send_bytes(200, b"(chua co log)", "text/plain; charset=utf-8")
                return self.send_bytes(200, fpath.read_bytes()[-65536:], "text/plain; charset=utf-8")
            if method == "GET" and path == "/api/health":
                cfg = load_config()
                return self.send_json(200, {"ok": True, "zsign": resolve_zsign() is not None,
                                            "base_url": self.base_url(),
                                            "auth_enabled": bool(cfg.get("admin_token")),
                                            "signed_ttl": SIGNED_TTL,
                                            "max_upload_mb": MAX_BODY // (1024 * 1024),
                                            "discord_url": cfg.get("discord_url", "https://discord.com/users/1507631783938752622"),
                                            "telegram_url": cfg.get("telegram_url", "https://t.me/domodd")})
            if method == "GET" and path == "/api/config":
                cfg = load_config()
                return self.send_json(200, {"base_url": cfg.get("base_url", ""),
                                            "auth_enabled": bool(cfg.get("admin_token"))})
            if method == "GET" and path == "/api/apps":
                apps = [{k: v for k, v in a.items() if k != "owner"} for a in get_apps_cached() if self.app_allowed(a)]
                return self.send_json(200, {"apps": apps})
            if method == "GET" and path == "/api/certs":
                return self.send_json(200, {"certs": [public_cert(c) for c in get_certs_cached() if self.cert_allowed(c)]})
            if method == "GET" and path == "/api/signed":
                return self.send_json(200, {"signed": [
                    {k: v for k, v in s.items() if k != "owner"} for s in get_signed_cached() if self.app_allowed(s)]})
            m = re.match(r"^/api/jobs/([0-9a-f]{32})$", path)
            if method == "GET" and m:
                jid = m.group(1)
                with JOBS_LOCK:
                    j = dict(JOBS[jid]) if jid in JOBS else None
                    if j is not None:
                        j["queue_ahead"] = max(0, SIGN_QUEUE.index(jid)) if jid in SIGN_QUEUE else 0
                if not j: return self.send_json(404, {"error": "Không thấy job ký."})
                return self.send_json(200, j)
            # API POST cấu hình
            if method == "POST" and path == "/api/config":
                if not self.require_admin(): return
                body = self.read_json()
                cfg = load_config()
                if "base_url" in body: cfg["base_url"] = str(body.get("base_url") or "").strip().rstrip("/")
                if body.get("admin_token"): cfg["admin_token"] = str(body["admin_token"]).strip()
                if body.get("clear_token"): cfg["admin_token"] = ""
                save_config(cfg)
                return self.send_json(200, {"ok": True, "base_url": cfg.get("base_url", ""),
                                            "auth_enabled": bool(cfg.get("admin_token"))})
            # upload IPA
            if method == "POST" and path == "/api/apps/upload":
                if not self.require_auth(): return
                tmp = WORK_DIR / f"up-{uuid.uuid4().hex}.ipa"
                WORK_DIR.mkdir(parents=True, exist_ok=True)
                try:
                    length = self.body_length()
                    # lỗi giữa chừng thì phần body còn lại không đọc được nữa: đóng kết nối
                    self._body_read = self.close_connection = True
                    fname = stream_multipart_file(self.rfile, length, self.headers.get("Content-Type"), ("file", "ipa"), tmp)
                    self.close_connection = False
                    if not fname: return self.send_json(400, {"error": "Thiếu file IPA (field 'file')."})
                    if not fname.lower().endswith((".ipa", ".zip")):
                        return self.send_json(400, {"error": "Chỉ nhận file .ipa hoặc .zip."})
                    try:
                        meta = import_app_path(tmp, fname)
                    except ValueError as e:
                        return self.send_json(400, {"error": str(e)})
                finally:
                    try: tmp.unlink()
                    except OSError: pass
                meta["owner"] = self.sid()
                store_meta(APPS_DIR, meta["id"], meta)
                return self.send_json(200, {"ok": True, "app": {k: v for k, v in meta.items() if k != "owner"}})
            # upload icon app tuỳ chỉnh (tạm trong WORK_DIR, dùng 1 lần khi ký)
            if method == "POST" and path == "/api/icons/upload":
                if not self.require_auth(): return
                try:
                    clen = int(self.headers.get("Content-Length") or 0)
                except ValueError:
                    clen = 0
                if clen > ICON_MAX + 1024 * 1024:
                    return self.send_json(413, {"error": "Icon quá lớn (tối đa 5 MB)."})
                parts, files = parse_multipart(self.read_body(), self.headers.get("Content-Type"))
                f = files.get("icon") or files.get("file")
                if not f: return self.send_json(400, {"error": "Thiếu file icon (field 'icon')."})
                fname, data = f
                if len(data) > ICON_MAX:
                    return self.send_json(413, {"error": "Icon quá lớn (tối đa 5 MB)."})
                try:
                    png = png_icon_bytes(data)
                except ValueError as e:
                    return self.send_json(400, {"error": str(e)})
                icon_id = uuid.uuid4().hex
                WORK_DIR.mkdir(parents=True, exist_ok=True)
                (WORK_DIR / f"icon-{icon_id}.png").write_bytes(png)
                return self.send_json(200, {"ok": True, "iconId": icon_id, "icon_id": icon_id})
            # upload tweak (.dylib/.deb) tuỳ chọn, dùng 1 lần khi ký
            if method == "POST" and path == "/api/tweaks/upload":
                if not self.require_auth(): return
                try:
                    clen = int(self.headers.get("Content-Length") or 0)
                except ValueError:
                    clen = 0
                if clen > TWEAK_MAX + 1024 * 1024:
                    return self.send_json(413, {"error": "Tweak quá lớn (tối đa 100 MB)."})
                parts, files = parse_multipart(self.read_body(), self.headers.get("Content-Type"))
                f = files.get("tweak") or files.get("file")
                if not f: return self.send_json(400, {"error": "Thiếu file tweak (field 'tweak')."})
                fname, data = f
                ext = Path(fname).suffix.lower()
                if ext not in (".dylib", ".deb"):
                    return self.send_json(400, {"error": "Chỉ nhận tweak .dylib hoặc .deb."})
                if len(data) > TWEAK_MAX:
                    return self.send_json(413, {"error": "Tweak quá lớn (tối đa 100 MB)."})
                tweak_id = uuid.uuid4().hex
                WORK_DIR.mkdir(parents=True, exist_ok=True)
                (WORK_DIR / f"tweak-{tweak_id}{ext}").write_bytes(data)
                return self.send_json(200, {"ok": True, "tweakId": tweak_id, "name": fname})
            # upload cert
            if method == "POST" and path == "/api/certs/upload":
                if not self.require_auth(): return
                parts, files = parse_multipart(self.read_body(), self.headers.get("Content-Type"))
                p12 = files.get("p12") or files.get("cert")
                mp = files.get("mobileprovision") or files.get("provision") or files.get("mp")
                if not p12 or not mp:
                    return self.send_json(400, {"error": "Cần file .p12 và .mobileprovision."})
                pw = parts.get("password", "")
                name = parts.get("name", "")
                # hỗ trợ zip cert (p12+mp+readme) trong 1 file
                try:
                    meta = import_cert_bytes(p12[1], mp[1], pw, name, self.new_cert_owner())
                except ValueError as e:
                    return self.send_json(400, {"error": str(e)})
                return self.send_json(200, {"ok": True, "cert": meta})
            # upload cert dạng zip
            if method == "POST" and path == "/api/certs/upload-zip":
                if not self.require_auth(): return
                parts, files = parse_multipart(self.read_body(), self.headers.get("Content-Type"))
                zf = files.get("file") or files.get("zip") or files.get("cert")
                if not zf: return self.send_json(400, {"error": "Thiếu file .zip chứng chỉ."})
                import io
                try:
                    z = zipfile.ZipFile(io.BytesIO(zf[1]))
                    names = z.namelist()
                    p12n = next((n for n in names if n.lower().endswith(".p12")), None)
                    mpn = next((n for n in names if n.lower().endswith(".mobileprovision")), None)
                    if not (p12n and mpn):
                        return self.send_json(400, {"error": "Zip cần chứa .p12 + .mobileprovision."})
                    cands = []
                    req_pw = parts.get("password", "")
                    if req_pw: cands.append(req_pw)
                    for n in names:
                        if n.lower().endswith(".txt"):
                            txt = z.read(n).decode("utf-8-sig", "replace")
                            cands += re.findall(r"[：:]\s*(\S+)", txt)
                    seen = []
                    for c in cands:
                        if c not in seen: seen.append(c)
                    last_err = "Không mở được .p12 (sai mật khẩu?)."
                    for c in seen:
                        try:
                            meta = import_cert_bytes(z.read(p12n), z.read(mpn), c, parts.get("name", "") or Path(zf[0]).stem,
                                                     self.new_cert_owner())
                            return self.send_json(200, {"ok": True, "cert": meta})
                        except ValueError as e:
                            last_err = str(e)
                    return self.send_json(400, {"error": last_err})
                except zipfile.BadZipFile:
                    return self.send_json(400, {"error": "File zip hỏng."})
            # kiểm tra cert của bản đã ký còn hợp lệ / chưa bị thu hồi (zsign -C, OCSP thật)
            m = re.match(r"^/api/signed/([0-9a-f]{32})/check-revocation$", path)
            if method == "POST" and m:
                if not self.require_auth(): return
                sid = m.group(1)
                ipa = SIGNED_DIR / sid / "app.ipa"
                zsign_bin = resolve_zsign()
                if not ipa.exists() or not zsign_bin:
                    return self.send_json(400, {"error": "Thiếu file IPA đã ký hoặc binary zsign."})
                try:
                    r = subprocess.run([str(zsign_bin), "-C", str(ipa)], capture_output=True,
                                       text=True, errors="replace", timeout=90)
                except Exception as e:
                    return self.send_json(500, {"error": f"Kiểm tra thất bại: {e}"})
                lines = [ln.strip() for ln in (r.stdout + r.stderr).splitlines() if ln.strip()]
                parsed = {}
                for ln in lines:
                    if ":" in ln:
                        k, v = ln.split(":", 1)
                        parsed[k.replace(">>>", "").strip().lower()] = v.strip()
                return self.send_json(200, {"ok": r.returncode == 0,
                                            "ocsp": parsed.get("ocsp", ""),
                                            "expires": parsed.get("expires", ""),
                                            "signed": parsed.get("signed", ""),
                                            "name": parsed.get("name", ""),
                                            "lines": lines})
            # ký
            if method == "POST" and path == "/api/sign":
                if not self.require_auth(): return
                body = self.read_json()
                app_id = str(body.get("appId", "")).strip()
                cert_id = str(body.get("certId", "")).strip()
                bundle_id = str(body.get("bundleId", "")).strip()
                app_name = str(body.get("appName", "")).strip()
                bundle_version = str(body.get("bundleVersion", "")).strip()
                icon_id = str(body.get("iconId", "")).strip()
                tweak_id = str(body.get("tweakId", "")).strip()
                if icon_id:
                    if not valid_id(icon_id):
                        return self.send_json(400, {"error": "iconId không hợp lệ."})
                    if not (WORK_DIR / f"icon-{icon_id}.png").exists():
                        return self.send_json(400, {"error": "Icon không tồn tại hoặc đã hết hạn, tải lại icon."})
                if tweak_id:
                    if not valid_id(tweak_id):
                        return self.send_json(400, {"error": "tweakId không hợp lệ."})
                    if not list(WORK_DIR.glob(f"tweak-{tweak_id}.*")):
                        return self.send_json(400, {"error": "Tweak không tồn tại hoặc đã hết hạn, tải lại tweak."})
                if not (valid_id(app_id) and valid_id(cert_id)):
                    return self.send_json(400, {"error": "Chọn IPA và chứng chỉ."})
                app_meta = read_meta(APPS_DIR, app_id)
                if not self.app_allowed(app_meta):
                    return self.send_json(403, {"error": "IPA không thuộc phiên này."})
                cert_meta = read_meta(CERTS_DIR, cert_id)
                if not self.cert_allowed(cert_meta): return self.send_json(400, {"error": "Chứng chỉ không tồn tại."})
                if not bundle_id: bundle_id = app_meta.get("bundle_id", "")
                jid = uuid.uuid4().hex
                set_job(jid, status="running", progress=2, log=["Bắt đầu ký…"])
                with JOBS_LOCK:
                    SIGN_QUEUE.append(jid)
                t = threading.Thread(target=run_sign_job,
                                     args=(jid, app_id, cert_id, bundle_id, app_name, bundle_version,
                                           bool(body.get("cleanup")), bool(body.get("ephemeralCert")),
                                           icon_id or None, tweak_id or None,
                                           bool(body.get("removeExtensions")), bool(body.get("fileSharing"))),
                                     daemon=True)
                t.start()
                return self.send_json(200, {"ok": True, "jobId": jid})
            # xoá
            if method == "DELETE":
                m = re.match(r"^/api/(apps|certs|signed)/([0-9a-f]{32})$", path)
                if m:
                    if not self.require_auth(): return
                    kind_map = {"apps": APPS_DIR, "certs": CERTS_DIR, "signed": SIGNED_DIR}
                    kind_dir = kind_map[m.group(1)]
                    allowed = self.cert_allowed if m.group(1) == "certs" else self.app_allowed
                    meta = read_meta(kind_dir, m.group(2))
                    # cert chung (không owner) chỉ admin được xoá
                    if m.group(1) == "certs" and meta and not meta.get("owner"):
                        allowed = lambda _m: self.is_admin()
                    if not allowed(meta):
                        return self.send_json(403, {"error": "Không thuộc phiên này."})
                    if delete_entity(kind_dir, m.group(2)):
                        return self.send_json(200, {"ok": True})
                    return self.send_json(404, {"error": "Không tìm thấy."})
            return self.send_json(404, {"error": "Không có đường dẫn này."})
        except ValueError as e:
            return self.send_json(400, {"error": str(e)})
        except Exception as e:
            log.exception("HTTP 500 %s %s", getattr(self, "command", "?"), getattr(self, "path", "?"))
            return self.send_json(500, {"error": "Lỗi máy chủ, hãy thử lại."})

BLANK_PNG = bytes.fromhex(
    "89504e470d0a1a0a0000000d4948445200000001000000010806000000"
    "1f15c4890000000a49444154789c6360000000020001e221bc330000000049454e44ae426082")

def main():
    ap = argparse.ArgumentParser(description="IPA Signer web server")
    ap.add_argument("--host", default=os.environ.get("HOST", "127.0.0.1"))
    ap.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8787")))
    ap.add_argument("--https-cert", default="")
    ap.add_argument("--https-key", default="")
    args = ap.parse_args()
    setup_logging()
    for d in (APPS_DIR, CERTS_DIR, SIGNED_DIR, WORK_DIR):
        d.mkdir(parents=True, exist_ok=True)
    threading.Thread(target=_purge_loop, daemon=True).start()
    load_revocation()
    threading.Thread(target=refresh_revocation, daemon=True).start()
    if not CONFIG_PATH.exists():
        save_config(load_config())
    seed_from_input()
    zsign_ok = ZSIGN.exists() or shutil.which("zsign") is not None
    httpd = ThreadingHTTPServer((args.host, args.port), Handler)
    if args.https_cert and args.https_key:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(args.https_cert, args.https_key)
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
        scheme = "https"
    else:
        scheme = "http"
    print(f"IPA Signer: {scheme}://{args.host}:{args.port}  (zsign={'OK' if zsign_ok else 'THIẾU - cài zsign native'})")
    log.info("IPA Signer khởi động %s://%s:%s zsign=%s signed_ttl=%ss", scheme, args.host, args.port, "OK" if zsign_ok else "missing", SIGNED_TTL)
    print("HTTPS công khai: dùng Cloudflare Tunnel / Render TLS trỏ về container (xem README). Ctrl+C để dừng.")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nĐã dừng.")

if __name__ == "__main__":
    main()
