# noxint — recon toolkit

OSINT CLI: username enumeration (106 situs otomatis + 22 manual), phone intelligence, email enrichment,
IP/domain recon, name search. Console output (rich) + JSON/Markdown/HTML reports.

```bash
noxint user torvalds
noxint user alice --variants --search-fallback
noxint phone +6281234567890
noxint email someone@example.com
noxint ip 8.8.8.8
noxint name "Joko Widodo"
noxint photo /path/foto.jpg       # EXIF + GPS + reverse image
noxint sites
```

## Install

```bash
bash install.sh          # local venv + deps + ~/.local/bin/noxint
```

Layout: package at `~/Projects/noxint`, venv at `~/Projects/noxint/.venv`,
launcher at `~/.local/bin/noxint` (works from any cwd via `PYTHONPATH`).

Manual:
```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
./bin/noxint user someone
```

## Pipeline features

| # | Feature | Where |
|---|---|---|
| 1 | TLS impersonation (curl_cffi, Chrome profile) — bypasses many Cloudflare checks | `core/http.py` |
| 2 | FlareSolverr fallback for JS challenges (cookies cached per host) | `--flare URL` |
| 3 | Search-engine fallback for blocked sites (strict URL+name validation) | `--search-fallback` |
| 4 | holehe-style email account checks (Spotify/X verified, more best-effort) | `email` |
| 5 | Real WhatsApp (Baileys) + Telegram (Telethon) registration probes | `tools/`, env-gated |
| 6 | Indonesian sources: operator prefix table, SINTA authors, PDDikti dorks | `phone`, `name` |
| 7 | Proxy pool + rotation per request | `--proxy-file` |
| 8 | Username variant scanning | `--variants` |
| 9 | SQLite cache + NEW/GONE diff between runs | automatic |
| 10 | Site database validator (false-positive hunter) | `tools/validate_sites.py` |

## Commands

### `user <username>`
109 sites concurrently, classified:
- `FOUND` — HTTP 2xx (body-verified where configured) or positive marker
- `not_found` — 404/410/4xx or negative marker
- `UNKNOWN` — Cloudflare/captcha/403/429/5xx (not guessed)

Flags: `--cat social dev gaming ...` · `--only-found` · `--no-manual`
`--variants` (scan `user_`, `user.`, `user1`, `user.id`, ... on dev/social/gaming/messaging sites)
`--variant-limit N` · `--search-fallback` · `--no-cache` · `--workers N`

Runs are stored in `.workdir/cache/noxint.db`; new/gone accounts are marked `NEW` / `GONE`.

Alternate endpoints used where the HTML site is blocked: GitHub API, Medium RSS,
Mastodon API, Dev.to API, Codeforces API, Lichess API, Bluesky resolveHandle.

### `config` / `session`

```bash
noxint config                              # key + session status table
noxint config --set NUMVERIFY_KEY=xxxx     # stored in ~/.config/noxint/keys.env (chmod 600)
noxint config --unset NUMVERIFY_KEY
noxint session wa 6281234567890            # link WhatsApp (Baileys pairing code)
noxint session tg 6281234567890            # link Telegram (Telethon login)
```

Keys from `keys.env` are auto-loaded on every run.

### `phone <number>`
Offline: E.164/national/international formats, region, carrier, geo, timezone,
line type, Indonesian operator prefix table (Telkomsel/Indosat/XL/AXIS/Tri/Smartfren).

**Lokasi:**
- `city` — nomor seluler Indonesia: lookup prefix HLR offline (`data/hlr_id.json`,
  2378 prefix, dataset 2016, sumber: semutijo.com via HLR-Lookup-Class) → misal
  `081234567890` → `Surabaya, Malang, Madiun, Jember`
- nomor tetap (fixed line): city dari area code libphonenumber → `021...` → `Greater Jakarta`
- provider API (kalau key di-set): `location` dari numverify/abstract → `city_source = provider API`
- `city_source` selalu menunjukkan asal datanya (bukan karangan)
- **desa/kelurahan tidak bisa diturunkan dari nomor seluler** — nomor tidak memuat
  lokasi setingkat desa; sources table menandainya `n/a`, isi asli dari web mentions
  atau provider API (HLR/pemilik data).

Optional keyed providers (env): `NUMVERIFY_KEY`, `VERIPHONE_KEY`,
`ABSTRACT_PHONE_KEY`, `IPQS_KEY`, `TWILIO_SID`+`TWILIO_TOKEN`.

Real registration probes (opt-in):
```bash
# WhatsApp via Baileys
cd tools && npm i
node wa_check.js --pair 6281234567890     # once
export NOXINT_WA=1

# Telegram via Telethon
pip install telethon
export TG_API_ID=... TG_API_HASH=...
python tools/tg_check.py --login +6281234567890   # once
export NOXINT_TG=1
```

Web mentions: search-engine hits containing the number (strict match). Note: on
Indonesian ISP networks (Internet Positif) DuckDuckGo/Mojeek are blocked and Bing
often serves unrelated cached results — hits are only accepted when the number
appears in the URL/title/snippet, otherwise the source reports 0.

Output is data-first: a `sources` table shows exactly what was queried and what
was unavailable. No fake results, no implied findings.
Links: WhatsApp, Telegram, Truecaller, GetContact, Sync.me, SpyDialer, OLX,
Tokopedia, Shopee, Facebook people, Google/Bing dork.

### `photo <file|url>`
- EXIF (Pillow / exiftool): kamera, model, software, tanggal, artist, GPS
- GPS → desimal + **reverse geocode (Nominatim)** → desa/kelurahan, kota, kecamatan, provinsi
- file lokal → upload ke catbox (otomatis, `--no-upload` untuk matikan)
- reverse image: agregasi SerpAPI (`engine=google_reverse_image`, perlu `SERPAPI_KEY`)
  + link langsung Google Lens / Yandex / TinEye / Bing / Baidu / SauceNAO
- link GPS: Google Maps + OSM

### `email <address>`
- Gravatar existence
- emailrep.io (free tier)
- HIBP breaches (`HIBP_API_KEY`)
- GitHub commit author search
- DNS: MX, SPF, DMARC, mail provider
- Account existence — **deep probe**: 122 endpoint dari paket `holehe` (async httpx)
  + 8 endpoint kustom (Spotify, X, Adobe, dll). Auto-verifier: tiap endpoint dites
  pakai email random (`nx<18char>@gmail.com`) — endpoint yang balik `exists=True`
  / error / rate-limit → ditandai **unverified** dan dilewati sampai re-verify
  (TTL 7 hari untuk yang lolos, 6 jam untuk yang gagal).
  Cache: `.workdir/cache/probe_verify.json`
  Flag: `--no-probe` · `--probe-all` (sertakan unverified) · `--reverify` (paksa)
  Hasil diurutkan: exists=True dulu.
- Links: DeHashed, LeakCheck, IntelX, HIBP, Hunter, Have I Been Sold

### `ip <ip|domain>`
Resolution, reverse DNS, ip-api geo/ASN/proxy flags, ipinfo, Shodan InternetDB,
AbuseIPDB (`ABUSEIPDB_KEY`), Shodan host (`SHODAN_KEY`), **reverse IP domains**
(hackertarget), links (Censys, VirusTotal, GreyNoise, urlscan, crt.sh, SecurityTrails, Wayback).

### `name "<full name>"`
Bing scrape (redirects unwrapped), Google via `SERPAPI_KEY`, **SINTA authors**
(`sinta.kemdiktisaintek.go.id`), name variants, 18 dorks (LinkedIn, Facebook,
Instagram, X, GitHub, TikTok, PDF, news, Kaskus, SINTA, PDDikti).

## Global flags

```
--proxy URL            http(s) proxy
--proxy-file FILE      rotate proxies (one per line)
--flare URL            FlareSolverr endpoint (http://127.0.0.1:8191)
--impersonate PROFILE  curl_cffi profile (default chrome124)
--backend NAME         curl_cffi | requests
--timeout SEC          default 12
--rate N               requests/sec
--jitter SEC
--workers N            default 10
--cookie STR           raw Cookie header (cf_clearance)
--user-agent STR
--insecure
--json                 raw JSON on stdout (tables to stderr)
--no-report
```

Env: `NOXINT_COOKIE`, `NOXINT_REGION` (default `ID`), `NOXINT_BACKEND`,
`NOXINT_IMPERSONATE`, `NOXINT_WA`, `NOXINT_TG`, `FLARESOLVERR_URL`.

## FlareSolverr

```bash
docker run -d --name flaresolverr -p 8191:8191 ghcr.io/flaresolverr/flaresolverr:latest
noxint user alice --flare http://127.0.0.1:8191
```
Solves JS/captcha pages, returns HTML + sets `cf_clearance` cookie (cached per host).

## Output

`~/Projects/noxint/.workdir/reports/noxint_<kind>_<target>_<ts>.{json,md,html}`
Cache: `.workdir/cache/noxint.db`

## Site database

`data/sites.json` — `auto` (machine checks) + `manual` (links only).

```json
{"name":"GitHub","url":"https://api.github.com/users/{u}","type":"status","absent_status":[404],"cat":"dev"}
{"name":"Steam","url":"https://steamcommunity.com/id/{u}","type":"marker",
 "absent_markers":["The specified profile could not be found"],"cat":"gaming"}
{"name":"Bluesky","url":"https://public.api.bsky.app/xrpc/com.atproto.identity.resolveHandle?handle={u}.bsky.app",
 "type":"json","path":"did","cat":"social"}
{"name":"Roblox","url":"https://users.roblox.com/v1/usernames/users","type":"json-post",
 "json":{"usernames":["{u}"],"excludeBannedUsers":false},"path":"data","cat":"gaming"}
```

Extra keys: `verify:"body"`, `required:[...]`, `absent_status:[...]`,
`present_markers:[...]`, `blocked_markers:[...]`, `no_retry:true`.

### Validate the database

```bash
python tools/validate_sites.py                     # random username -> any FOUND is a false positive
python tools/validate_sites.py --known torvalds    # false negatives (informational)
python tools/validate_sites.py --fix               # move false positives to manual
```

## Tests

```bash
.venv/bin/python -m unittest discover -s tests -v    # 30 tests
```

## Limitations (honest)

- Cloudflare-protected sites still return `UNKNOWN` unless FlareSolverr is running
  or `--cookie cf_clearance=...` is supplied. The tool never guesses a profile.
- Search fallback (Bing) is rate-limited/unstable; results are only accepted when the
  hit URL host matches the site and the username appears in URL/title/snippet.
- holehe-style email checks: only Spotify and X are verified working; others are
  best-effort and expose raw evidence so you can judge.
- WhatsApp probe requires a linked Baileys session; Telegram requires API credentials
  and a logged-in Telethon session. Without them the fields report `skipped`.
- HIBP, Twilio, numverify, IPQS, AbuseIPDB, Shodan, SerpAPI need keys.
