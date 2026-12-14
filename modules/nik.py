"""Offline Indonesian NIK (16-digit KTP) parser + optional public web mention / provider lookup."""
import hashlib
import os
import re
from datetime import date
from urllib.parse import quote_plus

from ..core.search import bing, ddg_lite, serpapi
from ..core.util import now_iso

PROVINCES = {
    "11": "Aceh",
    "12": "Sumatera Utara",
    "13": "Sumatera Barat",
    "14": "Riau",
    "15": "Jambi",
    "16": "Sumatera Selatan",
    "17": "Bengkulu",
    "18": "Lampung",
    "19": "Kepulauan Bangka Belitung",
    "21": "Kepulauan Riau",
    "31": "DKI Jakarta",
    "32": "Jawa Barat",
    "33": "Jawa Tengah",
    "34": "DI Yogyakarta",
    "35": "Jawa Timur",
    "36": "Banten",
    "51": "Bali",
    "52": "Nusa Tenggara Barat",
    "53": "Nusa Tenggara Timur",
    "61": "Kalimantan Barat",
    "62": "Kalimantan Tengah",
    "63": "Kalimantan Selatan",
    "64": "Kalimantan Timur",
    "65": "Kalimantan Utara",
    "71": "Sulawesi Utara",
    "72": "Sulawesi Tengah",
    "73": "Sulawesi Selatan",
    "74": "Sulawesi Tenggara",
    "75": "Gorontalo",
    "76": "Sulawesi Barat",
    "81": "Maluku",
    "82": "Maluku Utara",
    "91": "Papua",
    "92": "Papua Barat",
    "93": "Papua Selatan",
    "94": "Papua Tengah",
    "95": "Papua Pegunungan",
    "96": "Papua Barat Daya",
}

REGENCIES = {
    "1171": "Kota Banda Aceh",
    "1271": "Kota Medan",
    "1371": "Kota Padang",
    "1471": "Kota Pekanbaru",
    "1571": "Kota Jambi",
    "1671": "Kota Palembang",
    "1771": "Kota Bengkulu",
    "1871": "Kota Bandar Lampung",
    "2171": "Kota Batam",
    "3171": "Kota Jakarta Selatan",
    "3172": "Kota Jakarta Timur",
    "3173": "Kota Jakarta Pusat",
    "3174": "Kota Jakarta Barat",
    "3175": "Kota Jakarta Utara",
    "3201": "Kabupaten Bogor",
    "3204": "Kabupaten Bandung",
    "3216": "Kabupaten Bekasi",
    "3271": "Kota Bogor",
    "3273": "Kota Bandung",
    "3275": "Kota Bekasi",
    "3276": "Kota Depok",
    "3374": "Kota Semarang",
    "3372": "Kota Surakarta (Solo)",
    "3404": "Kabupaten Sleman",
    "3471": "Kota Yogyakarta",
    "3515": "Kabupaten Sidoarjo",
    "3573": "Kota Malang",
    "3578": "Kota Surabaya",
    "3603": "Kabupaten Tangerang",
    "3671": "Kota Tangerang",
    "3674": "Kota Tangerang Selatan",
    "5103": "Kabupaten Badung",
    "5171": "Kota Denpasar",
    "6171": "Kota Pontianak",
    "6371": "Kota Banjarmasin",
    "6471": "Kota Balikpapan",
    "6472": "Kota Samarinda",
    "7171": "Kota Manado",
    "7371": "Kota Makassar",
}


def _generation(year):
    if year >= 2013:
        return "Gen Alpha"
    if year >= 1997:
        return "Gen Z"
    if year >= 1981:
        return "Millennial"
    if year >= 1965:
        return "Gen X"
    return "Baby Boomer+"


def parse_nik(raw_nik):
    digits = re.sub(r"[^0-9]", "", str(raw_nik or ""))
    if len(digits) != 16:
        return {"valid": False, "error": f"expected 16 digits, got {len(digits)}", "input": str(raw_nik)}

    prov_code = digits[0:2]
    reg_code = digits[0:4]
    kec_code = digits[0:6]
    dd_raw = int(digits[6:8])
    mm = int(digits[8:10])
    yy = int(digits[10:12])
    serial = digits[12:16]

    province = PROVINCES.get(prov_code)
    if not province:
        return {"valid": False, "error": f"unknown province code {prov_code}", "nik": digits}

    gender = "Female" if dd_raw > 40 else "Male"
    dd = dd_raw - 40 if dd_raw > 40 else dd_raw

    today = date.today()
    cur_yy = today.year % 100
    year = (2000 + yy) if yy <= cur_yy else (1900 + yy)

    try:
        dob = date(year, mm, dd)
    except ValueError:
        return {"valid": False, "error": f"invalid birth date {dd:02d}-{mm:02d}-{year}", "nik": digits}

    age = today.year - dob.year - ((today.month, today.day) < (dob.month, dob.day))
    regency = REGENCIES.get(reg_code) or f"Kab/Kota kode {reg_code}"
    reg_type = "Kota" if int(digits[2:4]) >= 71 else "Kabupaten"

    return {
        "valid": True,
        "nik": digits,
        "sha256": hashlib.sha256(digits.encode()).hexdigest(),
        "province_code": prov_code,
        "province": province,
        "regency_code": reg_code,
        "regency": regency,
        "regency_type": reg_type,
        "district_code": kec_code,
        "gender": gender,
        "birth_date": dob.isoformat(),
        "age": age,
        "generation": _generation(year),
        "serial": serial,
    }


def _extract_name_candidates(nik_digits, hits):
    """Extract plausible name mentions near the NIK in public search snippets/titles."""
    cands = []
    label_re = re.compile(
        r"(?i:nama(?:\s+lengkap)?|a\.?n\.?|atas\s+nama)\s*[:\-]?\s*"
        r"([A-Z][A-Za-z'.]+(?:\s+[A-Z][A-Za-z'.]+){0,4})",
    )
    for h in hits:
        blob = f"{h.get('title', '')} | {h.get('snippet', '')}"
        for m in label_re.finditer(blob):
            cand = re.sub(r"\s+", " ", m.group(1)).strip(" .,-|")
            if cand and nik_digits not in cand and cand not in cands:
                cands.append(cand)
    return cands[:10]


def search_mentions(engine, nik_digits):
    """Search public engines for exact 16-digit NIK mentions (strict match)."""
    q = f'"{nik_digits}"'
    hits = []
    sources = {}
    seen_urls = set()

    for label, fn in (("google_serpapi", serpapi), ("ddg_lite", ddg_lite), ("bing", bing)):
        res = fn(engine, q, count=20)
        if res.get("skipped"):
            sources[label] = res["skipped"]
            continue
        if res.get("error"):
            sources[label] = res["error"]
            continue
        raw = res.get("results") or []
        matched = 0
        for item in raw:
            blob = " ".join([item.get("url", ""), item.get("title", ""), item.get("snippet", "")])
            if nik_digits in blob and item.get("url") not in seen_urls:
                seen_urls.add(item["url"])
                hits.append(item)
                matched += 1
        sources[label] = f"ok ({matched} exact hits)"

    return hits, sources, _extract_name_candidates(nik_digits, hits)


def _provider_lookup(engine, nik_digits):
    """Optional operator-configured NIK API endpoint (NOXINT_NIK_API_URL)."""
    url_tpl = os.environ.get("NOXINT_NIK_API_URL", "").strip()
    if not url_tpl or engine is None:
        return None
    url = url_tpl.replace("{nik}", nik_digits) if "{nik}" in url_tpl else f"{url_tpl.rstrip('/')}/{nik_digits}"
    headers = {}
    key = os.environ.get("NOXINT_NIK_API_KEY", "").strip()
    if key:
        headers["Authorization"] = f"Bearer {key}"
    r = engine.get(url, headers=headers)
    if r is None or r.status_code >= 400:
        return {"error": f"http {r.status_code}" if r else "request failed"}
    try:
        return r.json()
    except ValueError:
        return {"error": "invalid json"}


def run(raw_nik, engine=None, use_providers=True):
    parsed = parse_nik(raw_nik)
    sections = {}
    links = []
    if parsed.get("valid"):
        digits = parsed["nik"]
        parsed["name"] = None
        parsed["name_source"] = "not encoded in 16-digit NIK (offline)"

        if use_providers and engine is not None:
            prov = _provider_lookup(engine, digits)
            if prov:
                sections["provider"] = prov
                if isinstance(prov, dict) and prov.get("name"):
                    parsed["name"] = prov["name"]
                    parsed["name_source"] = "provider API"

            hits, sources, name_cands = search_mentions(engine, digits)
            sections["sources"] = sources
            if hits:
                sections["web_mentions"] = hits
            if name_cands:
                sections["name_candidates"] = name_cands
                if not parsed["name"]:
                    parsed["name"] = name_cands[0]
                    parsed["name_source"] = "public web mention (unverified)"

        q = quote_plus(f'"{digits}"')
        links = [
            {"name": "DPT KPU (Cek DPT Online)", "url": "https://cekdptonline.kpu.go.id/"},
            {"name": "Google exact NIK", "url": f"https://www.google.com/search?q={q}"},
            {"name": "Bing exact NIK", "url": f"https://www.bing.com/search?q={q}"},
            {"name": "Google go.id", "url": f"https://www.google.com/search?q=site%3Ago.id+{q}"},
            {"name": "Google PDF", "url": f"https://www.google.com/search?q=filetype%3Apdf+{q}"},
        ]

    return {
        "kind": "nik",
        "target": parsed.get("nik") or str(raw_nik),
        "timestamp": now_iso(),
        "info": parsed,
        "sections": sections,
        "links": links,
    }
