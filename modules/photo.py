"""Image OSINT: EXIF extraction, GPS reverse geocode, reverse image search."""
import io
import os
import re
import shutil
import subprocess
import time
from urllib.parse import quote_plus

from ..core.util import now_iso

EXIFTOOL = shutil.which("exiftool")

EXIF_FIELDS = [
    "FileName", "Directory", "FileSize", "FileType", "ImageWidth", "ImageHeight",
    "Make", "Model", "LensModel", "Software", "Artist", "Copyright",
    "DateTime", "DateTimeOriginal", "CreateDate", "ModifyDate",
    "GPSLatitude", "GPSLongitude", "GPSAltitude", "GPSDestBearing",
    "XPComment", "XPTitle", "XPAuthor", "ImageDescription", "HostComputer",
    "SerialNumber", "OwnerName", "Lens", "FocalLength", "ISO", "ExposureTime",
]

GPS_TAGS = {
    1: "lat_ref", 2: "lat", 3: "lon_ref", 4: "lon",
    5: "alt_ref", 6: "alt", 29: "date",
}


def _via_exiftool(path):
    out = subprocess.run([EXIFTOOL, "-json", "-n", path],
                         capture_output=True, text=True, timeout=30)
    data = (json_loads(out.stdout) or {})
    return {k: v for k, v in data.items() if v not in (None, "", [])}


def json_loads(s):
    import json
    try:
        return json.loads(s)
    except ValueError:
        return None


def _gps_value(vals):
    def num(v):
        try:
            return float(v)
        except (TypeError, ValueError):
            return 0.0
    if len(vals) == 3:
        d, m, s = (num(v) for v in vals)
        return d + m / 60.0 + s / 3600.0
    return num(vals[0])


def _gps_decimal(gps):
    lat = _gps_value(gps.get("lat"))
    lon = _gps_value(gps.get("lon"))
    if gps.get("lat_ref") == "S":
        lat = -lat
    if gps.get("lon_ref") == "W":
        lon = -lon
    if lat == 0 and lon == 0:
        return None
    return round(lat, 6), round(lon, 6)


def _val_str(v):
    if isinstance(v, bytes):
        try:
            v = v.decode("utf-16") if b"\x00" in v[:4] else v.decode("utf-8", "replace")
        except Exception:
            v = v[:64].hex()
    s = str(v).strip()
    if not s or s.startswith("b'") or len(s) > 120:
        return ""
    return s


def _xmp_fields(data):
    m = re.search(rb"<x:xmpmeta.*?</x:xmpmeta>", data, re.S)
    if not m:
        return {}
    blob = m.group(0).decode("utf-8", "replace")
    out = {}
    for pat, key in (
        (rb"<xmp:CreateDate>([^<]+)", "XMP_CreateDate"),
        (rb"<xmp:CreatorTool>([^<]+)", "XMP_CreatorTool"),
        (rb"<tiff:DateTimeOriginal>([^<]+)", "XMP_DateTimeOriginal"),
        (rb"exif:DateTimeOriginal=[\"']([^\"']+)", "XMP_DateTimeOriginal"),
        (rb"<dc:creator>\s*<rdf:Alt>(.*?)</rdf:Alt>", "XMP_Creator"),
    ):
        mm = re.search(pat, blob, re.S)
        if mm:
            out[key] = re.sub(r"<[^>]+>", "", mm.group(1)).strip()[:80]
    return out


def _via_pillow(data):
    from PIL import Image
    from PIL.ExifTags import Base as ExifBase

    img = Image.open(io.BytesIO(data))
    exif = img.getexif()
    from PIL.ExifTags import TAGS
    out = {"Format": img.format, "Size": f"{img.width}x{img.height}"}
    if img.info.get("icc_profile"):
        out["ICCProfile"] = f"{len(img.info['icc_profile'])} bytes"
    for tag_id, val in exif.items():
        name = TAGS.get(tag_id, hex(tag_id))
        sval = _val_str(val)
        if sval:
            out[name] = sval
    try:
        sub = exif.get_ifd(0x8769)  # Exif IFD (DateTimeOriginal, LensModel, ...)
        for tag_id, val in sub.items():
            name = TAGS.get(tag_id, hex(tag_id))
            sval = _val_str(val)
            if sval and name not in out:
                out[name] = sval
    except Exception:
        pass
    out.update(_xmp_fields(data))
    gps = {}
    try:
        ifd = exif.get_ifd(0x8825)  # GPS IFD
        gps = {GPS_TAGS.get(k, k): v for k, v in ifd.items()}
    except Exception:
        gps = {}
    if gps:
        out["_gps_raw"] = {k: v for k, v in gps.items()}
        dec = _gps_decimal(gps)
        if dec:
            out["GPSLatitude"] = dec[0]
            out["GPSLongitude"] = dec[1]
    return {k: v for k, v in out.items() if v not in (None, "", [], {})}


def extract(data):
    """EXIF dict from raw bytes (Pillow first, exiftool only for files)."""
    try:
        return _via_pillow(data)
    except Exception:
        return {}


def filename_hint(path):
    """IMG-20260406-WA0083.jpg -> WhatsApp, 2026-04-06, no 83."""
    base = os.path.basename(path)
    out = {}
    m = re.match(r"IMG-(\d{4})(\d{2})(\d{2})-WA(\d+)", base, re.I)
    if m:
        out["platform"] = "WhatsApp"
        out["filename_date"] = f"{m.group(1)}-{m.group(2)}-{m.group(3)}"
        out["filename_index"] = int(m.group(4))
        return out
    m = re.match(r"IMG[-_](\d{8})[-_](\d{6})", base)
    if m:
        out["filename_date"] = f"{m.group(1)[:4]}-{m.group(1)[4:6]}-{m.group(1)[6:]}"
    for pat, name in ((r"[-_]TG(\d+)", "Telegram"), (r"SNAP", "Snapchat"),
                      (r"[-_]FB(\d+)", "Facebook"), (r"Screenshot", "screenshot")):
        if re.search(pat, base, re.I):
            out["platform"] = name
            break
    return out


def image_hashes(data):
    """dhash + ahash (hex) untuk pencarian duplikat."""
    try:
        from PIL import Image
        img = Image.open(io.BytesIO(data))
        g = img.convert("L")
        bits = []
        small = list(g.resize((9, 8)).getdata())
        for r in range(8):
            for c in range(8):
                bits.append("1" if small[r * 9 + c] < small[r * 9 + c + 1] else "0")
        dhash = format(int("".join(bits), 2), "016x")
        a = list(g.resize((8, 8)).getdata())
        avg = sum(a) / len(a)
        abits = "".join("1" if v >= avg else "0" for v in a)
        ahash = format(int(abits, 2), "016x")
        return {"dhash": dhash, "ahash": ahash}
    except Exception:
        return {}


def reverse_geocode(lat, lon, engine=None):
    url = "https://nominatim.openstreetmap.org/reverse"
    params = {"lat": lat, "lon": lon, "format": "json", "zoom": 16,
              "accept-language": "id"}
    r = None
    if engine is not None:
        r = engine.get(url, params=params,
                       headers={"User-Agent": "noxint-research/1.0"})
    if r is None or r.status_code != 200:
        return {"error": "reverse geocode failed"}
    try:
        d = r.json()
    except ValueError:
        return {"error": "invalid json"}
    if d.get("error"):
        return {"error": str(d["error"])}
    addr = d.get("address", {}) or {}
    return {
        "display": d.get("display_name", ""),
        "desa/kelurahan": addr.get("village") or addr.get("suburb") or addr.get("neighbourhood") or "",
        "kota": addr.get("city") or addr.get("town") or addr.get("county") or "",
        "kecamatan": addr.get("suburb") or addr.get("city_district") or "",
        "provinsi": addr.get("state") or addr.get("province") or addr.get("region") or "",
        "negara": addr.get("country", ""),
    }


def _post(url, files, data=None, headers=None, timeout=45, tries=2):
    import requests
    h = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                       "AppleWebKit/537.36 Chrome/126 Safari/537.36"}
    if headers:
        h.update(headers)
    last = None
    for _ in range(tries):
        try:
            r = requests.post(url, data=data or {}, files=files, headers=h, timeout=timeout)
            if r.status_code == 200:
                return r
            last = f"http {r.status_code}"
        except requests.RequestException as exc:
            last = str(exc)[:60]
    return last


def upload(data, filename="image.jpg"):
    """Upload host-hopping: tmpfiles → catbox → litterbox. Return direct image URL."""
    # 1) tmpfiles: response JSON -> halaman -> link /dl/ (langsung image/jpeg)
    out = _post("https://tmpfiles.org/api/v1/upload",
                {"file": (filename, data, "image/jpeg")}, timeout=40, tries=3)
    if not isinstance(out, str) and out is not None:
        try:
            j = out.json()
            page = (j.get("data") or {}).get("url", "")
            if page.startswith("http"):
                import requests
                r = requests.get(page, timeout=30,
                                 headers={"User-Agent": "Mozilla/5.0"})
                m = re.search(r"https://tmpfiles\.org/dl/[^\s\"'<>]+", r.text)
                if m:
                    return m.group(0)
        except Exception:
            pass
    # 2) catbox
    out = _post("https://catbox.moe/user/api.php",
                {"fileToUpload": (filename, data, "image/jpeg")},
                data={"reqtype": "fileupload"}, timeout=45, tries=3)
    if isinstance(out, str) and out.startswith("http"):
        return out
    # 3) litterbox (catbox temporary)
    out = _post("https://litterbox.catbox.moe/resources/internals/api.php",
                {"fileToUpload": (filename, data, "image/jpeg")},
                data={"reqtype": "fileupload", "time": "1h"},
                timeout=45, tries=2)
    if isinstance(out, str) and out.startswith("http"):
        return out
    return ""


def manual_links():
    """Halaman upload manual (dibuka di browser kalau upload otomatis gagal)."""
    return [
        {"name": "TinEye (upload)", "url": "https://tineye.com/"},
        {"name": "Google Lens (upload)", "url": "https://lens.google.com/"},
        {"name": "Yandex Images (upload)", "url": "https://yandex.com/images/"},
        {"name": "Bing Visual (upload)", "url": "https://www.bing.com/visualsearch"},
        {"name": "Baidu (upload)", "url": "https://graph.baidu.com/"},
        {"name": "SauceNAO (upload)", "url": "https://saucenao.com/"},
    ]


def links_for(url):
    e = quote_plus(url, safe="")
    return [
        {"name": "Google Lens", "url": f"https://lens.google.com/uploadbyurl?url={e}"},
        {"name": "Yandex Images", "url": f"https://yandex.com/images/search?rpt=imageview&url={e}"},
        {"name": "TinEye", "url": f"https://tineye.com/search?url={e}"},
        {"name": "Bing Visual", "url": f"https://www.bing.com/images/search?view=detailv2&iss=sbi&form=SBIVSP&q=imgurl:{e}"},
        {"name": "Baidu", "url": f"https://graph.baidu.com/s?pcurl={e}"},
        {"name": "SauceNAO", "url": f"https://saucenao.com/search.php?url={e}"},
        {"name": "Google dork", "url": f"https://www.google.com/search?q=%22{e}%22"},
    ]


def serpapi_reverse(engine, image_url, key=None, count=20):
    import os
    key = key or os.environ.get("SERPAPI_KEY")
    if not key:
        return {"skipped": "set SERPAPI_KEY"}
    r = engine.get("https://serpapi.com/search.json",
                   params={"engine": "google_reverse_image", "image_url": image_url,
                           "api_key": key, "num": count})
    if r is None:
        return {"error": "request failed"}
    try:
        d = r.json()
    except ValueError:
        return {"error": f"http {r.status_code}"}
    if "error" in d:
        return {"error": d["error"]}
    out = []
    for it in d.get("image_results", []) or []:
        out.append({
            "title": (it.get("title") or "").strip(),
            "source": it.get("source", ""),
            "url": it.get("link", ""),
            "thumb": it.get("thumbnail", ""),
        })
    return {"engine": "google_reverse_image", "count": len(out), "results": out}


def fetch(url):
    import requests
    r = requests.get(url, timeout=45, headers={"User-Agent": "Mozilla/5.0"})
    if r.status_code != 200:
        raise IOError(f"http {r.status_code}")
    return r.content, r.headers.get("Content-Type", "image/jpeg")


def run(engine, target, do_upload=True, use_serpapi=True):
    result = {"kind": "photo", "target": target, "timestamp": now_iso(),
              "info": {}, "sections": {}, "links": []}
    if re.match(r"^https?://", target, re.I):
        data, ctype = fetch(target)
        result["info"]["source"] = target
        result["info"]["bytes"] = len(data)
        image_url = target
    else:
        path = os.path.expanduser(target)
        with open(path, "rb") as f:
            data = f.read()
        result["info"]["source"] = path
        result["info"]["bytes"] = len(data)
        image_url = ""
        try:
            result["info"]["mtime"] = time.strftime(
                "%Y-%m-%d %H:%M:%S", time.localtime(os.path.getmtime(path)))
        except OSError:
            pass

    import hashlib
    result["info"]["sha256"] = hashlib.sha256(data).hexdigest()[:16]
    result["info"].update(image_hashes(data))
    if not re.match(r"^https?://", target, re.I):
        hint = filename_hint(target)
        if hint:
            result["info"].update(hint)

    exif = {}
    if EXIFTOOL:
        try:
            exif = _via_exiftool_via_tmp(data)
        except Exception:
            exif = {}
    if not exif:
        exif = extract(data)
    exif.pop("_gps_raw", None)
    result["sections"]["exif"] = exif
    if not any(k for k in exif if k not in ("Format", "Size", "ICCProfile")):
        result["info"]["exif"] = "kosong (WhatsApp/Telegram biasanya buang semua metadata)"

    lat, lon = exif.get("GPSLatitude"), exif.get("GPSLongitude")
    if isinstance(lat, float) and isinstance(lon, float):
        result["info"]["gps"] = f"{lat}, {lon}"
        result["sections"]["gps"] = reverse_geocode(lat, lon, engine)
        result["links"] += [
            {"name": "Google Maps", "url": f"https://www.google.com/maps?q={lat},{lon}"},
            {"name": "OSM", "url": f"https://www.openstreetmap.org/?mlat={lat}&mlon={lon}#map=17/{lat}/{lon}"},
        ]

    if not image_url and do_upload:
        image_url = upload(data, os.path.basename(result["info"]["source"]) or "image.jpg")
        if image_url:
            result["info"]["uploaded_url"] = image_url

    if image_url:
        result["info"]["reverse_image_url"] = image_url
        result["links"] += links_for(image_url)
        if use_serpapi:
            result["sections"]["reverse_results"] = serpapi_reverse(engine, image_url)
    else:
        result["info"]["note"] = ("upload otomatis gagal — buka link reverse di bawah "
                                  "di browser lalu upload file-nya (atau pakai URL)")
        result["links"] += manual_links()
    return result


def _via_exiftool_via_tmp(data):
    import tempfile
    with tempfile.NamedTemporaryFile(suffix=".jpg", delete=False) as f:
        f.write(data)
        p = f.name
    try:
        return _via_exiftool(p)
    finally:
        os.unlink(p)