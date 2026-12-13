"""Image OSINT: EXIF extraction, GPS reverse geocode, reverse image search."""
import io
import os
import re
import shutil
import subprocess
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


def _via_pillow(data):
    from PIL import Image
    from PIL.ExifTags import Base as ExifBase

    img = Image.open(io.BytesIO(data))
    exif = img.getexif()
    out = {"Format": img.format, "Size": f"{img.width}x{img.height}"}
    for name in ("Make", "Model", "Software", "Artist", "Copyright", "DateTime",
                 "ImageDescription", "LensModel", "HostComputer", "BodySerialNumber",
                 "OwnerName"):
        tag = getattr(ExifBase, name, None)
        if tag is None:
            continue
        val = exif.get(tag)
        if val:
            out[name] = str(val).strip()
    try:
        sub = exif.get_ifd(0x8769)  # Exif IFD
        dto = sub.get(36867) or sub.get(36868)  # DateTimeOriginal / CreateDate
        if dto:
            out["DateTimeOriginal"] = str(dto).strip()
        lens = sub.get(42036)
        if lens:
            out["LensModel"] = str(lens).strip()
    except Exception:
        pass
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


def upload(data, filename="image.jpg"):
    """Upload to a free host so URL-based reverse engines can see it."""
    import requests
    h = {"User-Agent": "Mozilla/5.0"}
    try:
        r = requests.post("https://catbox.moe/user/api.php",
                          data={"reqtype": "fileupload"},
                          files={"fileToUpload": (filename, data, "image/jpeg")},
                          headers=h, timeout=40)
        if r.status_code == 200 and r.text.startswith("http"):
            return r.text.strip()
    except Exception:
        pass
    try:
        r = requests.post("https://tmpfiles.org/api/v1/upload",
                          files={"file": (filename, data, "image/jpeg")},
                          headers=h, timeout=40)
        if r.status_code == 200 and r.text.startswith("http"):
            return r.text.strip()
    except Exception:
        pass
    return ""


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
        result["info"]["note"] = "upload gagal — pakai URL gambar atau upload manual lalu jalankan ulang"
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