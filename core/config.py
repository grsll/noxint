"""Persistent config: API keys and session detection (~/.config/noxint/keys.env)."""
import os

CONFIG_DIR = os.path.join(os.path.expanduser("~"), ".config", "noxint")
KEYS_FILE = os.path.join(CONFIG_DIR, "keys.env")

KNOWN_KEYS = [
    "SERPAPI_KEY", "HIBP_API_KEY", "NUMVERIFY_KEY", "VERIPHONE_KEY",
    "ABSTRACT_PHONE_KEY", "IPQS_KEY", "TWILIO_SID", "TWILIO_TOKEN",
    "IPINFO_TOKEN", "ABUSEIPDB_KEY", "SHODAN_KEY", "EMAILREP_KEY",
    "FLARESOLVERR_URL", "TG_API_ID", "TG_API_HASH",
]

TOGGLES = ["NOXINT_WA", "NOXINT_TG"]


def ensure_dir():
    os.makedirs(CONFIG_DIR, exist_ok=True)


def load_keys(override=True):
    """Load keys.env into os.environ (existing env wins unless override=False)."""
    if not os.path.exists(KEYS_FILE):
        return {}
    loaded = {}
    with open(KEYS_FILE, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            k, v = k.strip(), v.strip().strip('"').strip("'")
            loaded[k] = v
            if override or k not in os.environ:
                os.environ[k] = v
    return loaded


def save_keys(data):
    ensure_dir()
    with open(KEYS_FILE, "w", encoding="utf-8") as f:
        f.write("# noxint keys — chmod 600\n")
        for k in sorted(data):
            f.write(f"{k}={data[k]}\n")
    os.chmod(KEYS_FILE, 0o600)


def set_key(key, value):
    data = read_keys()
    data[key] = value
    save_keys(data)


def unset_key(key):
    data = read_keys()
    data.pop(key, None)
    save_keys(data)


def read_keys():
    out = {}
    if not os.path.exists(KEYS_FILE):
        return out
    with open(KEYS_FILE, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                out[k.strip()] = v.strip()
    return out


def mask(value):
    if not value:
        return ""
    if len(value) <= 8:
        return value[:2] + "***"
    return value[:4] + "***" + value[-2:]


def status(root):
    keys = read_keys()
    rows = []
    for k in KNOWN_KEYS:
        val = keys.get(k) or os.environ.get(k, "")
        rows.append((k, "set" if val else "missing", mask(val)))
    wa_auth = os.path.join(root, ".workdir", "wa_auth")
    tg_session = os.path.join(root, ".workdir", "tg.session")
    sessions = [
        ("WhatsApp session", "ready" if os.path.isdir(wa_auth) else "missing",
         "node tools/wa_check.js --pair <number>"),
        ("Telegram session", "ready" if os.path.exists(tg_session) else "missing",
         "python tools/tg_check.py --login +62..."),
        ("FlareSolverr", "set" if os.environ.get("FLARESOLVERR_URL") else "missing",
         "docker run -p 8191:8191 ghcr.io/flaresolverr/flaresolverr"),
    ]
    return rows, sessions
