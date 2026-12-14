import json
import os
import sys
import unittest
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from noxint.core import cache, config, report, search  # noqa: E402
from noxint.modules import email as email_mod  # noqa: E402
from noxint.modules import email_accounts  # noqa: E402
from noxint.modules import photo, probe  # noqa: E402
from noxint.modules import name as name_mod  # noqa: E402
from noxint.modules import phone as phone_mod  # noqa: E402
from noxint.modules import username as user_mod  # noqa: E402


def resp(status, body="", payload=None):
    r = SimpleNamespace(status_code=status, text=body, headers={})
    r.json = lambda: payload if payload is not None else json.loads(body)
    return r


class ClassifyTests(unittest.TestCase):
    def test_status_404(self):
        st, _ = user_mod._classify({"type": "status"}, "x", resp(404, "nope"))
        self.assertEqual(st, "not_found")

    def test_status_200(self):
        st, _ = user_mod._classify({"type": "status"}, "x", resp(200, "<html/>"))
        self.assertEqual(st, "found")

    def test_verify_body_requires_username(self):
        site = {"type": "status", "verify": "body"}
        self.assertEqual(user_mod._classify(site, "alice", resp(200, "hi"))[0], "unknown")
        self.assertEqual(user_mod._classify(site, "alice", resp(200, "profile alice"))[0], "found")

    def test_absent_marker(self):
        site = {"type": "marker", "absent_markers": ["no such user"]}
        self.assertEqual(user_mod._classify(site, "x", resp(200, "No Such User"))[0], "not_found")
        self.assertEqual(user_mod._classify(site, "x", resp(200, "profile"))[0], "found")

    def test_required_marker(self):
        site = {"type": "marker", "required": ["tgme_page_title"]}
        self.assertEqual(user_mod._classify(site, "x", resp(200, "nothing"))[0], "not_found")

    def test_blocked_cloudflare(self):
        site = {"type": "status"}
        self.assertEqual(user_mod._classify(site, "x", resp(200, "Just a moment..."))[0], "unknown")

    def test_soft_block(self):
        self.assertEqual(user_mod._classify({"type": "status"}, "x", resp(202, "ok"))[0], "unknown")

    def test_json_path(self):
        site = {"type": "json", "path": "data"}
        self.assertEqual(user_mod._classify(site, "x", resp(200, payload={"data": []}))[0], "not_found")
        self.assertEqual(user_mod._classify(site, "x", resp(200, payload={"data": [{"id": 1}]}))[0], "found")

    def test_json_absent_status(self):
        site = {"type": "json", "path": "did", "absent_status": [400]}
        self.assertEqual(user_mod._classify(site, "x", resp(400, payload={}))[0], "not_found")

    def test_redirect_not_found(self):
        r = SimpleNamespace(status_code=200, text="login", headers={}, url="https://example.com/login")
        self.assertEqual(user_mod._classify({"type": "status"}, "alice", r)[0], "not_found")
        r302 = SimpleNamespace(status_code=302, text="", headers={"Location": "/login"}, url="")
        self.assertEqual(user_mod._classify({"type": "status", "allow_redirects": False}, "alice", r302)[0], "not_found")

    def test_wmn_e_string_m_string(self):
        site = {"e_code": 200, "e_string": "profile-card", "m_code": 200, "m_string": "User missing"}
        self.assertEqual(user_mod._classify(site, "alice", resp(200, "<div class='profile-card'>"))[0], "found")
        self.assertEqual(user_mod._classify(site, "alice", resp(200, "User missing"))[0], "not_found")


class PhoneTests(unittest.TestCase):
    def test_indonesian_mobile(self):
        info = phone_mod.analyze("081234567890", "ID")
        self.assertTrue(info["valid"])
        self.assertEqual(info["e164"], "+6281234567890")
        self.assertEqual(info["region"], "ID")
        self.assertEqual(info["type"], "mobile")
        self.assertTrue(info["carrier"])

    def test_invalid(self):
        info = phone_mod.analyze("123", "ID")
        self.assertFalse(info["valid"])

    def test_links_include_whatsapp(self):
        urls = {l["name"]: l["url"] for l in phone_mod.links("+6281234567890")}
        self.assertIn("6281234567890", urls["WhatsApp"])
        self.assertIn("Truecaller", urls)
        self.assertNotIn("GetContact", urls)


class NameTests(unittest.TestCase):
    def test_variants(self):
        v = name_mod.variants("Joko Widodo")
        self.assertIn("Widodo Joko", v)
        self.assertIn("JokoWidodo", v)
        self.assertIn("joko.widodo", v)
        self.assertIn("JWidodo", v)

    def test_unwrap_bing(self):
        u = ("https://www.bing.com/ck/a?!&&p=abc&u=a1aHR0cHM6Ly9lbC53aWtpcGVkaWEub3Jn"
             "L3dpa2kvSm9rb19XaWRvZG8&ntb=1")
        self.assertEqual(name_mod._unwrap_bing(u), "https://el.wikipedia.org/wiki/Joko_Widodo")

    def test_dorks_present(self):
        names = {d["name"] for d in name_mod.dorks("Test Name")}
        self.assertIn("LinkedIn", names)
        self.assertIn("Kaskus", names)


class EmailTests(unittest.TestCase):
    def test_gravatar_hash(self):
        site = {"type": "status"}
        r = resp(404, "not found")
        out = email_mod.gravatar(SimpleNamespace(get=lambda *a, **k: r), "Test@Example.com")
        self.assertFalse(out["exists"])
        import hashlib
        self.assertEqual(out["hash"], hashlib.md5(b"test@example.com").hexdigest())

    def test_dns_checks_uses_dig(self):
        with mock.patch.object(email_mod, "_dig", side_effect=lambda n, t: ["10 mx.google.com."] if t == "MX" else []):
            out = email_mod.dns_checks("example.com")
        self.assertEqual(out["mx"], ["10 mx.google.com."])
        self.assertEqual(out["mail_provider"], "Google Workspace")

    def test_run_structure(self):
        eng = SimpleNamespace(get=lambda *a, **k: resp(404, "no"))
        out = email_mod.run(eng, "a@b.co", use_providers=False, include_links=False)
        self.assertEqual(out["kind"], "email")
        self.assertIn("dns", out["sections"])


class SearchTests(unittest.TestCase):
    def test_unwrap_redirect(self):
        u = "https://www.bing.com/ck/a?!&&p=x&u=a1aHR0cHM6Ly9naXRodWIuY29tL3RvcnZhbGRz&ntb=1"
        self.assertEqual(search.unwrap_bing(u), "https://github.com/torvalds")

    def test_unwrap_ddg(self):
        u = "//duckduckgo.com/l/?uddg=https%3A%2F%2Fgithub.com%2Ftorvalds&rut=123"
        self.assertEqual(search.unwrap_ddg(u), "https://github.com/torvalds")

    def test_matches_requires_host_and_name(self):
        results = [
            {"url": "https://github.com/alice", "title": "alice", "snippet": ""},
            {"url": "https://other.com/alice", "title": "alice", "snippet": ""},
        ]
        self.assertEqual(search._matches(results, "github.com", "alice"), "https://github.com/alice")
        self.assertEqual(search._matches(results, "github.com", "bob"), "")


class CacheTests(unittest.TestCase):
    def test_diff(self):
        import tempfile
        with mock.patch.object(cache, "DB_PATH", os.path.join(tempfile.gettempdir(), "noxint_cache_test.db")):
            if os.path.exists(cache.DB_PATH):
                os.remove(cache.DB_PATH)
            recs = [{"name": "GitHub", "status": "not_found"}, {"name": "GitLab", "status": "not_found"}]
            cache.store("username", "t1", recs)
            recs2 = [{"name": "GitHub", "status": "found"}, {"name": "GitLab", "status": "not_found"}]
            changes = cache.store("username", "t1", recs2)
            self.assertEqual(changes["GitHub"], "new")
            self.assertEqual(changes["GitLab"], "same")
            recs3 = [{"name": "GitLab", "status": "not_found"}]
            changes3 = cache.store("username", "t1", recs3)
            self.assertEqual(changes3["GitHub"], "gone")


class ConfigTests(unittest.TestCase):
    def test_mask(self):
        self.assertEqual(config.mask(""), "")
        self.assertEqual(config.mask("abcd"), "ab***")
        m = config.mask("abcdefghijklmnop")
        self.assertTrue(m.startswith("abcd") and m.endswith("op"))

    def test_key_roundtrip(self):
        import tempfile
        with mock.patch.object(config, "KEYS_FILE", os.path.join(tempfile.gettempdir(), "noxint_keys.env")):
            if os.path.exists(config.KEYS_FILE):
                os.remove(config.KEYS_FILE)
            config.set_key("FOO_KEY", "bar123")
            self.assertEqual(config.read_keys()["FOO_KEY"], "bar123")
            data = config.load_keys()
            self.assertEqual(os.environ.get("FOO_KEY"), "bar123")
            config.unset_key("FOO_KEY")
            self.assertNotIn("FOO_KEY", config.read_keys())


class VariantTests(unittest.TestCase):
    def test_generate(self):
        v = user_mod.generate_variants("alice")
        self.assertIn("alice_", v)
        self.assertIn("alice.id", v)
        self.assertNotIn("alice", v)
        self.assertIn("alicebob", user_mod.generate_variants("alice.bob"))


class HlrTests(unittest.TestCase):
    def test_surabaya(self):
        out = phone_mod.hlr_lookup("+6281234567890")
        self.assertIsNotNone(out)
        self.assertIn("Surabaya", out["city"])
        self.assertEqual(out["operator"], "Telkomsel")

    def test_longest_prefix_wins(self):
        out = phone_mod.hlr_lookup("+6281111234567")
        self.assertIn("Jakarta", out["city"])

    def test_unknown_prefix(self):
        self.assertIsNone(phone_mod.hlr_lookup("+6289612345678"))
        self.assertIsNone(phone_mod.hlr_lookup("+15551234567"))

    def test_fixed_line_city(self):
        info = phone_mod.analyze("0215551234", "ID")
        self.assertTrue(info["city"])
        self.assertEqual(info["city_source"], "libphonenumber area code")

    def test_mobile_uses_hlr(self):
        info = phone_mod.analyze("081234567890", "ID")
        self.assertIn("Surabaya", info["city"])
        self.assertIn("HLR prefix", info["city_source"])


class EmailAccountTests(unittest.TestCase):
    def test_rule(self):
        self.assertTrue(email_accounts._eval_rule("status==20", {"status": 20}))
        self.assertFalse(email_accounts._eval_rule("status==20", {"status": 1}))
        self.assertTrue(email_accounts._eval_rule("taken==true", {"taken": True}))
        self.assertTrue(email_accounts._eval_rule("path:users.0.id", {"users": [{"id": 5}]}))
        self.assertFalse(email_accounts._eval_rule("path:users.0.id", {"users": []}))

    def test_path_helper(self):
        self.assertEqual(email_accounts._path({"a": {"b": 3}}, "a.b"), 3)
        self.assertIsNone(email_accounts._path({"a": 1}, "a.b"))


class PhonePrefixTests(unittest.TestCase):
    def test_telkomsel(self):
        self.assertEqual(phone_mod.operator_from_prefix("+628123456789"), "Telkomsel")

    def test_tri(self):
        self.assertEqual(phone_mod.operator_from_prefix("+628961234567"), "Tri (3)")

    def test_non_indonesian(self):
        self.assertEqual(phone_mod.operator_from_prefix("+15551234567"), "")


class PhotoTests(unittest.TestCase):
    def test_exif_and_gps(self):
        from PIL import Image
        from PIL.ExifTags import Base as ExifBase
        img = Image.new("RGB", (10, 10), (1, 2, 3))
        exif = img.getexif()
        exif[ExifBase.Make] = "AcmeCam"
        exif[ExifBase.DateTime] = "2024:05:01 10:30:00"
        gps = exif.get_ifd(0x8825)
        gps.update({1: "S", 2: (6.0, 12.0, 0.0), 3: "E", 4: (106.0, 48.0, 0.0)})
        import io
        buf = io.BytesIO()
        img.save(buf, format="JPEG", exif=exif.tobytes())
        out = photo.extract(buf.getvalue())
        self.assertEqual(out.get("Make"), "AcmeCam")
        self.assertAlmostEqual(out["GPSLatitude"], -6.2, places=3)
        self.assertAlmostEqual(out["GPSLongitude"], 106.8, places=3)

    def test_links(self):
        links = photo.links_for("https://example.com/a.jpg")
        names = {l["name"] for l in links}
        self.assertIn("Google Lens", names)
        self.assertIn("TinEye", names)
        self.assertIn("Yandex Images", names)

    def test_no_gps(self):
        from PIL import Image
        import io
        buf = io.BytesIO()
        Image.new("RGB", (5, 5)).save(buf, format="JPEG")
        out = photo.extract(buf.getvalue())
        self.assertNotIn("GPSLatitude", out)


class ProbeTests(unittest.TestCase):
    def test_registry_size(self):
        self.assertGreaterEqual(len(probe.registry()), 100)

    def test_verify_marks_broken(self):
        fake = [{"name": "good", "exists": False, "rateLimit": False},
                {"name": "bad", "exists": True, "rateLimit": False},
                {"name": "rl", "exists": False, "rateLimit": True},
                {"name": "dead", "exists": False, "rateLimit": False}]
        fake = [f for f in fake if f["name"] != "dead"]  # dead never appended
        import tempfile
        with mock.patch.object(probe, "registry") as reg, \
             mock.patch.object(probe, "_arun", return_value=fake), \
             mock.patch.object(probe, "VERIFY_FILE", os.path.join(tempfile.gettempdir(), "jejak_probe.json")):
            if os.path.exists(probe.VERIFY_FILE):
                os.remove(probe.VERIFY_FILE)
            reg.return_value = [{"name": n, "cat": "t", "fn": None}
                                for n in ("good", "bad", "rl", "dead")]
            v = probe.verify(force=True)
        self.assertTrue(v["good"]["verified"])
        self.assertFalse(v["bad"]["verified"])
        self.assertFalse(v["rl"]["verified"])
        self.assertFalse(v["dead"]["verified"])


class ReportTests(unittest.TestCase):
    def _sample(self):
        return {
            "kind": "username", "target": "alice", "timestamp": "2026-01-01T00:00:00+00:00",
            "checked": 2, "elapsed": 1.2,
            "results": [
                {"name": "GitHub", "url": "https://github.com/alice", "cat": "dev", "status": "found", "note": ""},
                {"name": "GitLab", "url": "https://gitlab.com/alice", "cat": "dev", "status": "not_found", "note": "http 404"},
                {"name": "Etsy", "url": "https://etsy.com/alice", "cat": "shop", "status": "unknown", "note": "blocked"},
            ],
            "manual": [{"name": "X", "url": "https://x.com/alice", "cat": "social"}],
        }

    def test_html(self):
        html = report.render_html(self._sample())
        self.assertIn("noxint — username report", html)
        self.assertIn("https://github.com/alice", html)
        self.assertIn("FOUND", html)

    def test_markdown(self):
        md = report.render_markdown(self._sample())
        self.assertIn("## Found", md)
        self.assertIn("[GitHub](https://github.com/alice)", md)
        self.assertIn("## Manual verification", md)

    def test_write_reports(self):
        with mock.patch.object(report, "REPORTS", "/tmp/opencode/noxint_test_reports"):
            os.makedirs(report.REPORTS, exist_ok=True)
            paths = report.write_reports(self._sample())
        for p in paths.values():
            self.assertTrue(os.path.exists(p))


if __name__ == "__main__":
    unittest.main()
