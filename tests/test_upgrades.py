import json
import os
import tempfile
import unittest
from unittest.mock import patch

from noxint import cli, tui
from noxint.core import cache, report
from noxint.core.http import SimpleResponse
from noxint.modules import batch, case, domain, enrich, name, nik, watch


class FakeEngine:
    def __init__(self, responses=None):
        self.responses = responses or {}
        self.posts = []

    def get(self, url, **kw):
        for pat, resp in self.responses.items():
            if pat in url:
                return resp
        return SimpleResponse(404, "")

    def post(self, url, **kw):
        self.posts.append((url, kw))
        for pat, resp in self.responses.items():
            if pat in url:
                return resp
        return SimpleResponse(200, '{"ok":true}')


class ReportUpgradeTests(unittest.TestCase):
    def test_obsidian_and_csv(self):
        d = {
            "kind": "username",
            "target": "alice",
            "timestamp": "2026-12-13T00:00:00Z",
            "checked": 1,
            "elapsed": 0.1,
            "results": [{
                "name": "GitHub", "status": "found", "url": "https://github.com/alice",
                "cat": "dev", "profile": {"display_name": "Alice", "pivots": ["alice@example.com"]}
            }],
            "manual": [],
        }
        obs = report.render_obsidian(d)
        self.assertIn("[[alice]]", obs)
        self.assertIn("[[alice@example.com]]", obs)
        csv_txt = report.render_csv(d)
        self.assertIn("has_account", csv_txt)
        self.assertIn("pivots_to", csv_txt)

    def test_write_reports_all(self):
        d = {"kind": "nik", "target": "3273010101900001", "timestamp": "2026-12-13T00:00:00Z",
             "info": {"valid": True}, "sections": {}, "links": []}
        with tempfile.TemporaryDirectory() as tmp, patch.object(report, "REPORTS", tmp):
            paths = report.write_reports(d, formats=["all"])
            self.assertEqual(set(paths.keys()), {"json", "html", "md", "obsidian", "csv"})
            for p in paths.values():
                self.assertTrue(os.path.exists(p))


class EnrichTests(unittest.TestCase):
    def test_extract_pivots(self):
        ioc = enrich.extract_pivots(["Reach me at bob@corp.id or @bob_dev https://bob.id"], self_username="alice")
        self.assertIn("bob@corp.id", ioc["emails"])
        self.assertIn("bob_dev", ioc["handles"])
        self.assertIn("https://bob.id", ioc["urls"])

    def test_enrich_github_and_html(self):
        eng = FakeEngine({
            "api.github.com/users/alice": SimpleResponse(200, json.dumps({
                "name": "Alice", "bio": "Sec @alice_alt", "location": "Jakarta",
                "email": "alice@example.org", "blog": "https://alice.dev", "followers": 10
            })),
            "example.com/u/alice": SimpleResponse(
                200,
                '<html><head><title>Alice Profile</title>'
                '<meta name="description" content="Contact: me@alice.dev"></head></html>'
            ),
        })
        gh = enrich.enrich_profile(eng, "GitHub", "https://github.com/alice", "alice")
        self.assertEqual(gh["display_name"], "Alice")
        self.assertIn("alice@example.org", gh["emails"])
        html_p = enrich.enrich_profile(eng, "CustomSite", "https://example.com/u/alice", "alice")
        self.assertEqual(html_p["display_name"], "Alice Profile")
        self.assertIn("me@alice.dev", html_p["emails"])


class DomainTests(unittest.TestCase):
    def test_passive_subdomains_and_rdap(self):
        eng = FakeEngine({
            "crt.sh": SimpleResponse(200, json.dumps([
                {"name_value": "api.example.com\n*.dev.example.com"}
            ])),
            "api.hackertarget.com": SimpleResponse(200, "mail.example.com,1.2.3.4\n"),
            "web.archive.org": SimpleResponse(200, json.dumps([["original"], ["https://blog.example.com/a"]])),
            "rdap.org/domain": SimpleResponse(200, json.dumps({
                "ldhName": "example.com",
                "status": ["clientTransferProhibited"],
                "events": [{"eventAction": "registration", "eventDate": "2020-01-01"}],
                "nameservers": [{"ldhName": "ns1.example.com"}],
            })),
        })
        subs, srcs = domain.passive_subdomains(eng, "example.com")
        self.assertEqual(subs, ["api.example.com", "blog.example.com", "dev.example.com", "mail.example.com"])
        self.assertTrue(srcs["crt.sh"].startswith("ok"))
        rd = domain.rdap_lookup(eng, "example.com")
        self.assertEqual(rd["registered"], "2020-01-01")
        self.assertEqual(rd["nameservers"], ["ns1.example.com"])


class NikAndNameTests(unittest.TestCase):
    def test_nik_male_and_female(self):
        m = nik.parse_nik("3273011508950001")
        self.assertTrue(m["valid"])
        self.assertEqual(m["province"], "Jawa Barat")
        self.assertEqual(m["regency"], "Kota Bandung")
        self.assertEqual(m["gender"], "Male")
        self.assertEqual(m["birth_date"], "1995-08-15")

        f = nik.parse_nik("3171025508980002")  # 15 + 40 = 55 -> Female
        self.assertTrue(f["valid"])
        self.assertEqual(f["province"], "DKI Jakarta")
        self.assertEqual(f["gender"], "Female")
        self.assertEqual(f["birth_date"], "1998-08-15")

    def test_nik_invalid(self):
        self.assertFalse(nik.parse_nik("12345")["valid"])
        self.assertFalse(nik.parse_nik("9901010101900001")["valid"])

    def test_nik_public_mention_name_extraction(self):
        html = (
            '<li class="b_algo"><h2><a href="https://example.go.id/sk.pdf">Pengumuman</a></h2>'
            '<div class="b_caption"><p>NIK 3273011508950001 Nama: Budi Santoso dinyatakan lolos.</p></div></li>'
        )
        eng = FakeEngine({"bing.com/search": SimpleResponse(200, html)})
        res = nik.run("3273011508950001", engine=eng, use_providers=True)
        self.assertEqual(res["info"]["name"], "Budi Santoso")
        self.assertEqual(res["info"]["name_source"], "public web mention (unverified)")
        self.assertEqual(len(res["sections"]["web_mentions"]), 1)

    def test_email_permutations_and_dorks(self):
        perms = name.generate_email_permutations("Budi Santoso", "corp.co.id")
        self.assertIn("budi.santoso@corp.co.id", perms)
        self.assertIn("bsantoso@corp.co.id", perms)
        dork_names = {d["name"] for d in name.dorks("Budi Santoso")}
        self.assertIn("LPSE (ID)", dork_names)
        self.assertIn("Putusan MA (ID)", dork_names)


class CaseWatchBatchTests(unittest.TestCase):
    def test_case_seed_detection_and_mermaid(self):
        self.assertEqual(case.detect_seed_type("alice@example.com"), "email")
        self.assertEqual(case.detect_seed_type("8.8.8.8"), "ip")
        self.assertEqual(case.detect_seed_type("+6281234567890"), "phone")
        self.assertEqual(case.detect_seed_type("example.com"), "domain")
        self.assertEqual(case.detect_seed_type("torvalds"), "username")
        mm = case.build_mermaid(
            [{"id": "a@b.com", "kind": "email"}, {"id": "a", "kind": "username"}],
            [{"src": "a@b.com", "rel": "local_part", "dst": "a"}],
        )
        self.assertIn("graph LR", mm)
        self.assertIn("local_part", mm)

    def test_watch_interval_and_webhook(self):
        self.assertEqual(watch.parse_interval("30s"), 30.0)
        self.assertEqual(watch.parse_interval("5m"), 300.0)
        self.assertEqual(watch.parse_interval("2h"), 7200.0)
        eng = FakeEngine()
        self.assertTrue(watch.send_webhook(eng, "https://hooks.example.com/1", "hello"))
        self.assertEqual(len(eng.posts), 1)

    def test_batch_nik(self):
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as tf:
            tf.write("# comment\n3273011508950001\n3171025508980002\n")
            path = tf.name
        try:
            targets = batch.load_targets(path)
            self.assertEqual(len(targets), 2)
            res = batch.run(FakeEngine(), "nik", targets)
            self.assertEqual(res["info"]["count"], 2)
            self.assertEqual(len(res["sections"]["summary"]), 2)
        finally:
            os.unlink(path)

    def test_cli_parsers(self):
        p = cli.build_parser()
        a1 = p.parse_args(["--tor", "--export", "obsidian,csv", "domain", "example.com"])
        self.assertTrue(a1.tor)
        self.assertEqual(a1.export, ["obsidian,csv"])
        a2 = p.parse_args(["nik", "3273011508950001"])
        self.assertEqual(a2.cmd, "nik")
        a3 = p.parse_args(["case", "alice@example.com", "--depth", "2"])
        self.assertEqual(a3.depth, 2)
        a4 = p.parse_args(["watch", "domain", "example.com", "--interval", "1h", "--count", "1"])
        self.assertEqual(a4.interval, "1h")
        a5 = p.parse_args(["batch", "nik", "targets.txt"])
        self.assertEqual(a5.kind, "nik")
        a6 = p.parse_args(["user", "alice", "--enrich"])
        self.assertTrue(a6.enrich)
        a7 = p.parse_args(["name", "Budi Santoso", "--domain", "corp.id"])
        self.assertEqual(a7.domain, "corp.id")
        a8 = p.parse_args(["tui"])
        self.assertEqual(a8.cmd, "tui")


class TuiTests(unittest.IsolatedAsyncioTestCase):
    async def test_tui_mounts_and_runs_nik(self):
        app = tui.NoxintApp()
        with patch("noxint.modules.nik.search_mentions", return_value=([], {"bing": "ok (0 exact hits)"}, [])):
            async with app.run_test() as pilot:
                app._sync_module_ui("nik")
                app.query_one("#sw-report").value = False
                app.query_one("#target-input").value = "3273011508950001"
                app.action_run_scan()
                await pilot.pause(0.4)
                table = app.query_one("#res-table")
                self.assertEqual(table.cursor_type, "row")
                self.assertGreater(table.row_count, 5)
                self.assertIsNotNone(app.last_result)
                self.assertEqual(app.last_result["info"]["province"], "Jawa Barat")
                app.action_clear_results()
                self.assertEqual(table.row_count, 0)

    async def test_tui_reports_row_selection(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(tui, "REPORTS", tmp):
            sample = os.path.join(tmp, "noxint_nik_123_20261213_000000.json")
            with open(sample, "w", encoding="utf-8") as f:
                json.dump({"kind": "nik", "target": "123", "info": {"valid": True}, "sections": {}}, f)
            app = tui.NoxintApp()
            async with app.run_test() as pilot:
                app._sync_module_ui("reports")
                table = app.query_one("#res-table")
                self.assertEqual(table.row_count, 1)
                table.focus()
                await pilot.press("enter")
                await pilot.pause(0.1)
                self.assertIsNotNone(app.last_result)
                self.assertEqual(app.last_result["target"], "123")
                self.assertEqual(app.query_one("#tabs").active, "tab-details")


if __name__ == "__main__":
    unittest.main()
