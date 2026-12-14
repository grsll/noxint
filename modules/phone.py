import json
import os
import shutil
import subprocess
import sys
from urllib.parse import quote

import phonenumbers
from phonenumbers import carrier, geocoder, timezone

from ..core.util import ROOT, now_iso

HLR_FILE = os.path.join(ROOT, "data", "hlr_id.json")
_OP = {"telkomsel": "Telkomsel", "indosat": "Indosat", "xl": "XL"}
_hlr_cache = None


def _hlr_data():
    global _hlr_cache
    if _hlr_cache is None:
        try:
            with open(HLR_FILE, encoding="utf-8") as f:
                _hlr_cache = json.load(f)
        except (OSError, ValueError):
            _hlr_cache = []
    return _hlr_cache


def hlr_lookup(e164):
    """Offline HLR prefix -> region for Indonesian numbers (Telkomsel/Indosat/XL)."""
    if not e164 or not e164.startswith("+62"):
        return None
    local = "0" + e164[3:]
    best = None
    for row in _hlr_data():
        p = row["prefix"]
        if local.startswith(p) and (best is None or len(p) > len(best["prefix"])):
            best = row
    if not best:
        return None
    return {"operator": _OP.get(best["operator"], best["operator"]),
            "city": best["city"], "matched_prefix": best["prefix"]}

TYPE_MAP = {
    phonenumbers.PhoneNumberType.MOBILE: "mobile",
    phonenumbers.PhoneNumberType.FIXED_LINE: "fixed_line",
    phonenumbers.PhoneNumberType.FIXED_LINE_OR_MOBILE: "fixed_line_or_mobile",
    phonenumbers.PhoneNumberType.TOLL_FREE: "toll_free",
    phonenumbers.PhoneNumberType.PREMIUM_RATE: "premium_rate",
    phonenumbers.PhoneNumberType.SHARED_COST: "shared_cost",
    phonenumbers.PhoneNumberType.VOIP: "voip",
    phonenumbers.PhoneNumberType.PERSONAL_NUMBER: "personal_number",
    phonenumbers.PhoneNumberType.PAGER: "pager",
    phonenumbers.PhoneNumberType.UAN: "uan",
    phonenumbers.PhoneNumberType.VOICEMAIL: "voicemail",
    phonenumbers.PhoneNumberType.UNKNOWN: "unknown",
}


def analyze(number, region=None):
    region = region or os.environ.get("NOXINT_REGION") or "ID"
    try:
        num = phonenumbers.parse(number, region)
    except phonenumbers.NumberParseException as exc:
        return {"input": number, "valid": False, "error": str(exc)}

    info = {
        "input": number,
        "e164": phonenumbers.format_number(num, phonenumbers.PhoneNumberFormat.E164),
        "international": phonenumbers.format_number(num, phonenumbers.PhoneNumberFormat.INTERNATIONAL),
        "national": phonenumbers.format_number(num, phonenumbers.PhoneNumberFormat.NATIONAL),
        "rfc3966": phonenumbers.format_number(num, phonenumbers.PhoneNumberFormat.RFC3966),
        "valid": phonenumbers.is_valid_number(num),
        "possible": phonenumbers.is_possible_number(num),
        "country_code": num.country_code,
        "national_number": num.national_number,
        "region": phonenumbers.region_code_for_number(num) or "",
        "carrier": carrier.name_for_number(num, "en") or "",
        "geo": geocoder.description_for_number(num, "en") or "",
        "geo_id": geocoder.description_for_number(num, "id") or "",
        "timezones": list(timezone.time_zones_for_number(num)),
        "type": TYPE_MAP.get(phonenumbers.number_type(num), "unknown"),
    }
    try:
        from phonenumbers.geocoder import country_name_for_number
        info["country"] = country_name_for_number(num, "en") or ""
    except Exception:
        info["country"] = ""
    info.update(_location(num, info))
    return info


def _location(num, info):
    """City resolution: HLR prefix table (ID mobile) -> area-code geocoder -> ''."""
    out = {"city": "", "city_source": ""}
    hlr = hlr_lookup(info.get("e164", ""))
    if hlr and info.get("type") in ("mobile", "fixed_line_or_mobile", "unknown"):
        out["city"] = hlr["city"]
        out["city_source"] = f'HLR prefix {hlr["matched_prefix"]} (dataset 2016, {hlr["operator"]})'
        out["hlr_operator"] = hlr["operator"]
        return out
    geo = info.get("geo", "")
    country = info.get("country", "")
    if geo and geo != country and geo != info.get("region", ""):
        out["city"] = geo
        out["city_source"] = "libphonenumber area code"
    return out


def providers(e164, timeout=12):
    import requests

    out = {}

    key = os.environ.get("NUMVERIFY_KEY")
    if key:
        try:
            out["numverify"] = requests.get(
                "http://apilayer.net/api/validate",
                params={"access_key": key, "number": e164, "format": 1},
                timeout=timeout).json()
        except Exception as exc:
            out["numverify"] = {"error": str(exc)}

    key = os.environ.get("VERIPHONE_KEY")
    if key:
        try:
            out["veriphone"] = requests.get(
                "https://api.veriphone.io/v2/verify",
                params={"phone": e164, "key": key}, timeout=timeout).json()
        except Exception as exc:
            out["veriphone"] = {"error": str(exc)}

    key = os.environ.get("ABSTRACT_PHONE_KEY")
    if key:
        try:
            out["abstractapi"] = requests.get(
                "https://phonevalidation.abstractapi.com/v1/",
                params={"api_key": key, "phone": e164}, timeout=timeout).json()
        except Exception as exc:
            out["abstractapi"] = {"error": str(exc)}

    key = os.environ.get("IPQS_KEY")
    if key:
        try:
            out["ipqualityscore"] = requests.get(
                f"https://ipqualityscore.com/api/json/phone/{key}/{e164}",
                timeout=timeout).json()
        except Exception as exc:
            out["ipqualityscore"] = {"error": str(exc)}

    sid = os.environ.get("TWILIO_SID")
    tok = os.environ.get("TWILIO_TOKEN")
    if sid and tok:
        try:
            out["twilio"] = requests.get(
                f"https://lookups.twilio.com/v2/PhoneNumbers/{e164}",
                params={"Fields": "line_type_intelligence,carrier"},
                auth=(sid, tok), timeout=timeout).json()
        except Exception as exc:
            out["twilio"] = {"error": str(exc)}
    return out


def links(e164):
    n = e164.lstrip("+")
    q = quote(e164)
    return [
        {"name": "WhatsApp", "url": f"https://wa.me/{n}"},
        {"name": "Telegram", "url": f"https://t.me/+{n}"},
        {"name": "Truecaller", "url": f"https://www.truecaller.com/search/id/{n}"},
        {"name": "Sync.me", "url": f"https://sync.me/search/?number={n}"},
        {"name": "Numlookup", "url": f"https://www.numlookup.com/?number={n}"},
        {"name": "Google dork", "url": f"https://www.google.com/search?q=%22{q}%22"},
        {"name": "Bing dork", "url": f"https://www.bing.com/search?q=%22{q}%22"},
        {"name": "DuckDuckGo dork", "url": f"https://duckduckgo.com/?q=%22{q}%22"},
    ]


WA_INVALID = "phone number shared via url is invalid"

ID_PREFIX = {
    "811": "Telkomsel", "812": "Telkomsel", "813": "Telkomsel",
    "821": "Telkomsel", "822": "Telkomsel", "823": "Telkomsel",
    "851": "Telkomsel", "852": "Telkomsel", "853": "Telkomsel",
    "814": "Indosat Ooredoo", "815": "Indosat Ooredoo", "816": "Indosat Ooredoo",
    "855": "Indosat Ooredoo", "856": "Indosat Ooredoo", "857": "Indosat Ooredoo",
    "858": "Indosat Ooredoo",
    "817": "XL Axiata", "818": "XL Axiata", "819": "XL Axiata",
    "859": "XL Axiata", "877": "XL Axiata", "878": "XL Axiata",
    "831": "AXIS", "832": "AXIS", "833": "AXIS", "838": "AXIS",
    "895": "Tri (3)", "896": "Tri (3)", "897": "Tri (3)", "898": "Tri (3)", "899": "Tri (3)",
    "881": "Smartfren", "882": "Smartfren", "883": "Smartfren", "884": "Smartfren",
    "885": "Smartfren", "886": "Smartfren", "887": "Smartfren", "888": "Smartfren",
    "889": "Smartfren",
}


def operator_from_prefix(e164):
    if not e164.startswith("+62"):
        return ""
    national = e164[3:]
    if national.startswith("8"):
        return ID_PREFIX.get(national[:3], "")
    return ""


def live_probes(e164):
    """Optional real registration checks: WhatsApp (Baileys) and Telegram (Telethon)."""
    out = {}
    digits = e164.lstrip("+")
    tools = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools")

    wa_js = os.path.join(tools, "wa_check.js")
    node = shutil.which("node")
    wa_session = os.path.join(os.path.dirname(tools), ".workdir", "wa_auth")
    if os.environ.get("NOXINT_WA") == "1" and node and os.path.isdir(wa_session):
        try:
            proc = subprocess.run([node, wa_js, digits], capture_output=True, text=True, timeout=120)
            for line in proc.stdout.splitlines():
                line = line.strip()
                if line.startswith("{"):
                    data = json.loads(line)
                    if str(data.get("number")) == digits:
                        out["whatsapp"] = data.get("registered")
        except (subprocess.SubprocessError, OSError, ValueError):
            out["whatsapp"] = None
    else:
        out["whatsapp"] = "skipped"

    tg_py = os.path.join(tools, "tg_check.py")
    if os.environ.get("NOXINT_TG") == "1" and os.environ.get("TG_API_ID"):
        try:
            proc = subprocess.run([sys.executable, tg_py, digits], capture_output=True,
                                  text=True, timeout=120)
            for line in proc.stdout.splitlines():
                line = line.strip()
                if line.startswith("{"):
                    data = json.loads(line)
                    if str(data.get("number", "")).lstrip("+") == digits:
                        out["telegram"] = data.get("registered")
        except (subprocess.SubprocessError, OSError, ValueError):
            out["telegram"] = None
    else:
        out["telegram"] = "skipped"
    return out


def web_hits(engine, e164, limit=6):
    """Real search hits that actually mention the number (strict match)."""
    from ..core import search
    digits = e164.lstrip("+")
    queries = [f'"{e164}"', f'"{digits}"']
    needles = [e164, digits]
    if e164.startswith("+62"):
        local_id = "0" + e164[3:]
        queries.append(f'"{local_id}"')
        needles.append(local_id)
    hits = []
    seen = set()
    for query in queries:
        data = search.search(engine, query, count=20)
        for res in data.get("results", []):
            url = res.get("url", "")
            blob = " ".join([url, res.get("title", ""), res.get("snippet", "")])
            if not any(n in blob for n in needles) or url in seen:
                continue
            seen.add(url)
            hits.append(res)
            if len(hits) >= limit:
                return hits
    return hits


def run(engine, number, region=None, use_providers=True, include_links=True):
    info = analyze(number, region)
    result = {
        "kind": "phone",
        "target": number,
        "timestamp": now_iso(),
        "info": info,
        "providers": {},
        "links": [],
    }
    if not info.get("valid"):
        result["note"] = "number is not valid for the given region — output is best-effort"
    if info.get("e164"):
        op = operator_from_prefix(info["e164"])
        if op:
            info["operator_prefix"] = op
    if use_providers and info.get("e164"):
        result["providers"] = providers(info["e164"])
        for pdata in result["providers"].values():
            if not isinstance(pdata, dict):
                continue
            loc = pdata.get("location") or pdata.get("city") or pdata.get("region")
            if loc and not info.get("city"):
                info["city"] = loc
                info["city_source"] = "provider API"
            if loc and info.get("city_source", "").startswith("provider") is False and                     info.get("type") == "mobile" and not info.get("city_source"):
                info["city"] = loc
                info["city_source"] = "provider API"
        live = live_probes(info["e164"])
        if any(v != "skipped" for v in live.values()):
            result["providers"]["live"] = live
        result["hits"] = web_hits(engine, info["e164"])
        village = ("n/a — nomor seluler tidak menyimpan lokasi setingkat desa; "
                   "pakai web mentions / provider API kalau ada")
        result["sources"] = {
            "carrier / region": "ok (offline libphonenumber)",
            "city / HLR": info.get("city") or info.get("city_source") or "no match in HLR table",
            "village (desa)": village if info.get("type") == "mobile" else "n/a (fixed line)",
            "whatsapp": live.get("whatsapp", "skipped"),
            "telegram": live.get("telegram", "skipped"),
            "api providers": ", ".join(result["providers"].keys()) or "none configured",
            "web mentions": f"{len(result['hits'])} hits" if result["hits"] else "0 (search engines blocked/unavailable)",
        }
        if not result["hits"] and not result["providers"] and all(
                v == "skipped" for v in live.values()):
            result["note"] = ("no live source configured: link a session (noxint session wa/tg) "
                              "or set an API key (noxint config --set NUMVERIFY_KEY=...)")
    if include_links and info.get("e164"):
        result["links"] = links(info["e164"])
    return result
