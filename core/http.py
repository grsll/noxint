"""HTTP engine: curl_cffi TLS impersonation, requests fallback, proxy pool,
rate limiting, FlareSolverr fallback for JS/Cloudflare challenges."""
import os
import random
import threading
import time
from urllib.parse import urlparse

try:
    from curl_cffi import requests as cffi_requests
    _HAS_CFFI = True
except Exception:  # pragma: no cover
    cffi_requests = None
    _HAS_CFFI = False

import requests
from requests.adapters import HTTPAdapter

UA_POOL = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:127.0) Gecko/20100101 Firefox/127.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14.5; rv:126.0) Gecko/20100101 Firefox/126.0",
    "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1",
]

BLOCK_MARKERS = (
    "just a moment", "client challenge", "attention required", "cf-challenge",
    "enable javascript and cookies", "are you a robot", "captcha",
    "access denied", "request blocked", "checking your browser",
)

IMPERSONATE = os.environ.get("NOXINT_IMPERSONATE", "chrome131")


class SimpleResponse:
    __slots__ = ("status_code", "text", "content", "headers", "url")

    def __init__(self, status_code, text="", headers=None, url=""):
        self.status_code = status_code
        self.text = text or ""
        self.content = self.text.encode("utf-8", "replace")
        self.headers = headers or {}
        self.url = url

    def json(self):
        import json
        return json.loads(self.text)


class ProxyPool:
    def __init__(self, proxies=None, proxy_file=None):
        self.items = []
        if proxies:
            self.items.extend(proxies if isinstance(proxies, (list, tuple)) else [proxies])
        if proxy_file and os.path.exists(proxy_file):
            with open(proxy_file, encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith("#"):
                        self.items.append(line)
        self._lock = threading.Lock()

    def __bool__(self):
        return bool(self.items)

    def next(self):
        if not self.items:
            return None
        with self._lock:
            return random.choice(self.items)


class RateLimiter:
    def __init__(self, rate=0.0, jitter=0.0):
        self.interval = 1.0 / rate if rate and rate > 0 else 0.0
        self.jitter = jitter or 0.0
        self._lock = threading.Lock()
        self._next = 0.0

    def wait(self):
        if not self.interval and not self.jitter:
            return
        with self._lock:
            now = time.monotonic()
            if self._next > now:
                time.sleep(self._next - now)
                now = time.monotonic()
            delay = self.interval + (random.uniform(0, self.jitter) if self.jitter else 0.0)
            self._next = now + delay


def is_blocked(resp):
    if resp is None:
        return False
    if resp.status_code in (403, 429, 503):
        return True
    if resp.status_code in (202, 203):
        return True
    low = (resp.text or "")[:20000].lower()
    return any(m in low for m in BLOCK_MARKERS)


class FlareSolverr:
    def __init__(self, endpoint=None, timeout=60):
        self.endpoint = (endpoint or os.environ.get("FLARESOLVERR_URL") or "").rstrip("/")
        self.timeout = timeout
        self._cookies = {}
        self._lock = threading.Lock()

    def __bool__(self):
        return bool(self.endpoint)

    def cookie_header(self, url):
        host = urlparse(url).netloc
        with self._lock:
            return self._cookies.get(host, "")

    def solve(self, url):
        if not self.endpoint:
            return None
        payload = {"cmd": "request.get", "url": url, "maxTimeout": int(self.timeout * 1000)}
        try:
            r = requests.post(self.endpoint + "/v1", json=payload, timeout=self.timeout + 10)
            data = r.json()
        except Exception:
            return None
        if data.get("status") != "ok":
            return None
        sol = data.get("solution") or {}
        html = sol.get("response") or ""
        status = int(sol.get("status") or 200)
        cookies = sol.get("cookies") or []
        if cookies:
            jar = "; ".join(f"{c.get('name')}={c.get('value')}" for c in cookies)
            with self._lock:
                self._cookies[urlparse(url).netloc] = jar
        return SimpleResponse(status, html, url=url)


class Engine:
    def __init__(self, proxy=None, proxy_file=None, timeout=12.0, rate=0.0,
                 jitter=0.0, insecure=False, user_agent=None, retries=1,
                 cookie=None, impersonate=None, flare=None, backend=None):
        self.timeout = timeout
        self.retries = retries
        self.pool = ProxyPool(proxy, proxy_file)
        self.verify = not insecure
        self.fixed_ua = user_agent
        self.cookie = cookie
        self.impersonate = impersonate or IMPERSONATE
        self.flare = flare if flare is not None else FlareSolverr()
        if backend is None:
            backend = os.environ.get("NOXINT_BACKEND") or ("curl_cffi" if _HAS_CFFI else "requests")
        self.backend = backend
        self.limiter = RateLimiter(rate, jitter)
        self._local = threading.local()

    def ua(self):
        return self.fixed_ua or random.choice(UA_POOL)

    def _session(self):
        s = getattr(self._local, "s", None)
        if s is not None:
            return s
        if self.backend == "curl_cffi" and _HAS_CFFI:
            for profile in (self.impersonate, "chrome124", "chrome120"):
                try:
                    s = cffi_requests.Session(impersonate=profile, verify=self.verify)
                    break
                except Exception:
                    s = None
            if s is None:
                s = requests.Session()
                adapter = HTTPAdapter(max_retries=self.retries, pool_connections=64, pool_maxsize=64)
                s.mount("https://", adapter)
                s.mount("http://", adapter)
                s.max_redirects = 8
        else:
            s = requests.Session()
            adapter = HTTPAdapter(max_retries=self.retries, pool_connections=64, pool_maxsize=64)
            s.mount("https://", adapter)
            s.mount("http://", adapter)
            s.max_redirects = 8
        self._local.s = s
        return s

    def _headers(self, url, extra=None, is_cffi=False):
        headers = dict(extra or {})
        if not is_cffi or self.fixed_ua:
            headers.setdefault("User-Agent", self.ua())
        if not is_cffi:
            headers.setdefault("Accept", "text/html,application/json;q=0.9,application/xhtml+xml,*/*;q=0.8")
            headers.setdefault("Accept-Language", "en-US,en;q=0.9,id;q=0.8")
            headers.setdefault("Cache-Control", "no-cache")
        cookie = self.cookie or ""
        flare_cookie = self.flare.cookie_header(url) if self.flare else ""
        if flare_cookie:
            cookie = (cookie + "; " if cookie else "") + flare_cookie
        if cookie:
            headers.setdefault("Cookie", cookie)
        return headers

    def request(self, method, url, **kw):
        self.limiter.wait()
        sess = self._session()
        is_cffi = _HAS_CFFI and isinstance(sess, cffi_requests.Session)
        headers = self._headers(url, kw.pop("headers", None), is_cffi=is_cffi)
        allow_redirects = kw.pop("allow_redirects", True)
        proxy = self.pool.next()
        proxies = {"http": proxy, "https": proxy} if proxy else None
        resp = None
        try:
            resp = sess.request(
                method, url, headers=headers, timeout=self.timeout,
                proxies=proxies, verify=self.verify, allow_redirects=allow_redirects, **kw
            )
        except TypeError:
            try:
                resp = sess.request(method, url, headers=headers,
                                    timeout=self.timeout, **kw)
            except Exception:
                resp = None
        except Exception:
            resp = None

        if is_blocked(resp) and self.flare:
            solved = self.flare.solve(url)
            if solved is not None and not is_blocked(solved):
                return solved
        return resp

    def get(self, url, **kw):
        return self.request("GET", url, **kw)

    def post(self, url, **kw):
        return self.request("POST", url, **kw)
