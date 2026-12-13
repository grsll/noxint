"""Account-existence checks for an email address (holehe-style, curated).

Each check returns True (account exists), False (no account), or None (unknown).
Only endpoints that are verifiable are marked `verified`; the rest are
best-effort and reported with their raw evidence.
"""
import json

CHECKS = [
    {
        "name": "Spotify",
        "verified": True,
        "method": "GET",
        "url": "https://spclient.wg.spotify.com/signup/public/v1/account",
        "params": {"validate": "1", "email": "{email}"},
        "kind": "json",
        "rule": "status==20",
    },
    {
        "name": "Twitter / X",
        "verified": True,
        "method": "GET",
        "url": "https://api.twitter.com/i/users/email_available.json",
        "params": {"email": "{email}"},
        "kind": "json",
        "rule": "taken==true",
    },
    {
        "name": "Adobe",
        "verified": False,
        "method": "POST",
        "url": "https://auth.services.adobe.com/signup/v2/webcompletionhandler",
        "params": {"email": "{email}"},
        "kind": "status",
        "exists_status": [200],
        "absent_status": [400, 404],
    },
    {
        "name": "Firefox Accounts",
        "verified": False,
        "method": "POST",
        "url": "https://api.accounts.firefox.com/v1/account/status",
        "json": {"email": "{email}"},
        "headers": {"Accept": "application/json", "Origin": "https://accounts.firefox.com"},
        "kind": "json",
        "rule": "exists==true",
    },
    {
        "name": "WordPress.com",
        "verified": False,
        "method": "GET",
        "url": "https://public-api.wordpress.com/rest/v1.1/users/email/exists",
        "params": {"email": "{email}"},
        "kind": "json",
        "rule": "exists==true",
    },
    {
        "name": "Pinterest",
        "verified": False,
        "method": "GET",
        "url": "https://www.pinterest.com/resource/EmailExistsResource/get/",
        "params": {"source_url": "/", "data": '{"options":{"email":"{email}"},"context":{}}'},
        "headers": {"Accept": "application/json", "X-Requested-With": "XMLHttpRequest"},
        "kind": "marker",
        "exists_markers": ['"email_exists": true', '"email_exists":true'],
        "absent_markers": ['"email_exists": false', '"email_exists":false'],
    },
    {
        "name": "Duolingo",
        "verified": False,
        "method": "GET",
        "url": "https://www.duolingo.com/2017-06-30/users",
        "params": {"email": "{email}"},
        "kind": "json",
        "rule": "path:users.0.id",
    },
]


def _path(obj, expr):
    cur = obj
    for part in expr.split("."):
        if part == "#":
            return len(cur) if isinstance(cur, list) else 0
        if isinstance(cur, dict):
            cur = cur.get(part)
        elif isinstance(cur, list):
            try:
                cur = cur[int(part)]
            except (ValueError, IndexError):
                return None
        else:
            return None
    return cur


def _eval_rule(rule, data):
    if rule.startswith("path:"):
        return bool(_path(data, rule[5:]))
    if not isinstance(data, dict):
        return None
    for clause in rule.split("&&"):
        clause = clause.strip()
        if "==" not in clause:
            continue
        key, val = clause.split("==", 1)
        key, val = key.strip(), val.strip()
        if val == "true":
            expected = True
        elif val == "false":
            expected = False
        else:
            try:
                expected = int(val)
            except ValueError:
                expected = val
        actual = _path(data, key)
        if actual != expected:
            return False
    return True


def _apply(check, engine, email):
    url = check["url"]
    kw = {}
    if check.get("params"):
        kw["params"] = {k: v.replace("{email}", email) for k, v in check["params"].items()}
    if check.get("json"):
        kw["json"] = {k: v.replace("{email}", email) if isinstance(v, str) else v
                      for k, v in check["json"].items()}
    if check.get("data"):
        kw["data"] = {k: v.replace("{email}", email) for k, v in check["data"].items()}
    if check.get("headers"):
        kw["headers"] = dict(check["headers"])
    r = engine.request(check.get("method", "GET"), url, **kw)
    if r is None:
        return None, "request failed"

    kind = check.get("kind", "status")
    if kind == "status":
        if r.status_code in check.get("absent_status", [404]):
            return False, f"http {r.status_code}"
        if r.status_code in check.get("exists_status", [200]):
            return True, f"http {r.status_code}"
        return None, f"http {r.status_code}"

    if kind == "json":
        try:
            data = r.json()
        except ValueError:
            return None, f"non-json (http {r.status_code})"
        verdict = _eval_rule(check.get("rule", ""), data)
        return verdict, json.dumps(data)[:160]

    if kind == "marker":
        low = (r.text or "").lower()
        if any(m.lower() in low for m in check.get("exists_markers", [])):
            return True, "marker hit"
        if any(m.lower() in low for m in check.get("absent_markers", [])):
            return False, "marker miss"
        return None, f"http {r.status_code}"

    return None, "unhandled kind"


def run(engine, email, include_unverified=True, only=None):
    out = []
    for check in CHECKS:
        if only and check["name"].lower() not in {o.lower() for o in only}:
            continue
        if not include_unverified and not check.get("verified"):
            continue
        exists, evidence = _apply(check, engine, email)
        out.append({
            "site": check["name"],
            "exists": exists,
            "verified": check.get("verified", False),
            "evidence": evidence,
        })
    return out
