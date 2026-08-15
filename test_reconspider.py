#!/usr/bin/env python3
"""Tests for reconspider — run with: python3 -m unittest test_reconspider"""

import unittest
import sys
sys.path.insert(0, ".")

from reconspider import extract_links, extract_js_routes, parse_robots, mutate, TECH_PATHS, TECH_SIGNS


class TestExtractLinks(unittest.TestCase):
    def test_href_extraction(self):
        html = '<a href="/admin/login">Login</a><img src="/images/logo.png">'
        links = extract_links(html, "https://example.com")
        self.assertIn("/admin/login", links)
        self.assertIn("/images/logo.png", links)

    def test_js_fetch(self):
        html = 'fetch("/api/users"); $.get("/data.json");'
        links = extract_links(html, "https://example.com")
        self.assertIn("/api/users", links)
        self.assertIn("/data.json", links)

    def test_api_paths(self):
        html = '"/api/v2/users" "/graphql" "/rest/items"'
        links = extract_links(html, "https://example.com")
        self.assertTrue(any("api" in l or "graphql" in l or "rest" in l for l in links))

    def test_external_excluded(self):
        html = '<a href="https://evil.com/steal">click</a>'
        links = extract_links(html, "https://example.com")
        self.assertNotIn("/steal", links)

    def test_query_strings_stripped(self):
        html = '"/api/users?page=2&limit=10" fetch("/api/posts?x=1")'
        links = extract_links(html, "https://example.com")
        self.assertIn("/api/users", links)
        self.assertIn("/api/posts", links)
        self.assertFalse(any("?" in l or "=" in l for l in links))

    def test_subdomain_stays_in_scope(self):
        html = '<a href="//cdn.example.com/asset.css">x</a>'
        links = extract_links(html, "https://example.com")
        self.assertNotIn("/asset.css", links)


class TestExtractJsRoutes(unittest.TestCase):
    def test_express_routes(self):
        js = "app.get('/admin', handler); router.post('/api/upload', upload);"
        routes = extract_js_routes(js)
        self.assertIn("/admin", routes)
        self.assertIn("/api/upload", routes)

    def test_react_router(self):
        js = "{ path: '/dashboard', component: Dashboard }"
        routes = extract_js_routes(js)
        self.assertIn("/dashboard", routes)

    def test_ignores_non_paths(self):
        js = "{ path: 'relative', component: Home }"
        routes = extract_js_routes(js)
        self.assertEqual(len(routes), 0)


class TestTechDetection(unittest.TestCase):
    def test_wordpress_patterns_exist(self):
        self.assertTrue(len(TECH_SIGNS["wordpress"]) > 0)

    def test_tech_paths_exist(self):
        self.assertTrue(len(TECH_PATHS["wordpress"]) > 0)
        self.assertTrue(len(TECH_PATHS["laravel"]) > 0)
        self.assertTrue(len(TECH_PATHS["spring"]) > 0)


class TestMutate(unittest.TestCase):
    def test_dir_mutations(self):
        mutations = set()
        for p in ["/admin", "/api", "/uploads"]:
            mutations |= mutate(p)
        self.assertTrue(any(".bak" in m for m in mutations))
        self.assertTrue(any(".old" in m for m in mutations))
        self.assertTrue(any(".php" in m for m in mutations))

    def test_file_mutations(self):
        mutations = set()
        mutations |= mutate("/config.php")
        self.assertTrue(any(".bak" in m for m in mutations))
        self.assertTrue(any(".old" in m for m in mutations))


class TestCheckPath(unittest.TestCase):
    def test_returns_four_tuple_with_title(self):
        from reconspider import check_path

        class FakeResp:
            status_code = 200
            headers = {"Content-Length": "42"}
            text = "<html><title>Admin Panel</title></html>"

        class FakeSession:
            def head(self, *a, **k):
                return FakeResp()
            def get(self, *a, **k):
                return FakeResp()

        result = check_path("https://example.com", "/admin", FakeSession())
        self.assertEqual(len(result), 4)
        self.assertEqual(result[0], "/admin")
        self.assertEqual(result[1], 200)
        self.assertEqual(result[2], "42")
        self.assertEqual(result[3], "Admin Panel")

    def test_head_blocked_falls_back_to_get(self):
        from reconspider import check_path

        class FakeResp:
            status_code = 200
            headers = {"Content-Length": "10"}
            text = "<title>Fell back</title>"

        class FakeSession:
            def head(self, *a, **k):
                raise OSError("HEAD blocked")
            def get(self, *a, **k):
                return FakeResp()

        result = check_path("https://example.com", "/api", FakeSession())
        self.assertEqual(result[1], 200)
        self.assertEqual(result[3], "Fell back")

    def test_no_title_when_disabled(self):
        from reconspider import check_path

        class FakeResp:
            status_code = 200
            headers = {"Content-Length": "10"}
            text = "<title>secret</title>"

        class FakeSession:
            def head(self, *a, **k):
                return FakeResp()
            def get(self, *a, **k):
                raise AssertionError("GET should not be called when titles disabled")

        result = check_path("https://example.com", "/api", FakeSession(),
                            want_title=False)
        self.assertEqual(result[3], "")


class TestAuthAndCookies(unittest.TestCase):
    def test_cookie_parsed(self):
        from reconspider import Pathfinder
        pf = Pathfinder("https://example.com", cookie="sessionid=abc123; theme=dark")
        self.assertEqual(pf.session.cookies.get("sessionid"), "abc123")
        self.assertEqual(pf.session.cookies.get("theme"), "dark")

    def test_basic_auth_parsed(self):
        from reconspider import Pathfinder
        pf = Pathfinder("https://example.com", auth="admin:s3cret")
        self.assertEqual(pf.session.auth, ("admin", "s3cret"))

    def test_host_header_set(self):
        from reconspider import Pathfinder
        pf = Pathfinder("http://1.2.3.4", host_header="example.com")
        self.assertEqual(pf.session.headers.get("Host"), "example.com")


class FakeVulnSession:
    """Mimics the vulnerable test site: raw reflection, MySQL/MSSQL errors,
    boolean SQLi, UNION injection, and time-based SLEEP delay."""

    def _get(self, url):
        import urllib.parse
        u = urllib.parse.urlparse(url)
        q = urllib.parse.parse_qs(u.query)
        val = q.get("id", q.get("q", [""]))[0] if q else ""
        return u.path, val

    def get(self, url, **kw):
        class R:
            status_code = 200
            text = ""
        r = R()
        path, val = self._get(url)
        if path == "/search":
            r.text = f"<p>You searched for: {val}</p>"
        elif path == "/item":
            if "'" in val:
                r.status_code = 500
                r.text = ("SQL syntax error near '' check the manual that "
                          "corresponds to your MySQL server version")
            else:
                r.text = f"<p>Item {val}</p>"
        elif path == "/user":
            if "AND 1=2" in val or "AND '1'='2" in val:
                r.text = "<p>No users found</p>"
            else:
                r.text = f"<p>admin user, id {val}</p>"
        elif path == "/union":
            import re
            ob = re.search(r"ORDER BY (\d+)", val)
            if ob and int(ob.group(1)) > 2:
                r.status_code = 500
                r.text = "MySQL error: Unknown column in order clause"
            else:
                m = re.search(r"UNION SELECT (\d+)", val)
                r.text = f"<p>Item {m.group(1) if m else val}</p>"
        else:
            r.text = f"<p>row {val}</p>"
        return r


class TestVulnScan(unittest.TestCase):
    def setUp(self):
        from reconspider import (inject_param, find_params, check_xss,
                                check_sqli_error, check_sqli_boolean,
                                check_sqli_union, check_sqli_time)
        self.inject_param = inject_param
        self.find_params = find_params
        self.check_xss = check_xss
        self.check_sqli_error = check_sqli_error
        self.check_sqli_boolean = check_sqli_boolean
        self.check_sqli_union = check_sqli_union
        self.check_sqli_time = check_sqli_time
        self.s = FakeVulnSession()

    def test_inject_param_replaces(self):
        self.assertEqual(
            self.inject_param("http://x/item?id=1", "id", "2"),
            "http://x/item?id=2")

    def test_inject_param_creates(self):
        self.assertEqual(
            self.inject_param("http://x/search", "q", "hi"),
            "http://x/search?q=hi")

    def test_xss_reflected(self):
        found = self.check_xss(self.s, "http://x/search", "q", "GET")
        self.assertTrue(found)
        self.assertIn("alert(1)", found[0][1])

    def test_xss_encoded_not_flagged(self):
        class SafeSession(FakeVulnSession):
            def get(self, url, **kw):
                import urllib.parse
                import html
                class R:
                    status_code = 200
                r = R()
                q = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
                val = html.escape(q.get("q", [""])[0]) if q else ""
                r.text = f"<p>{val}</p>"
                return r
        self.assertEqual(self.check_xss(SafeSession(), "http://x/search", "q", "GET"), [])

    def test_sqli_error_mysql(self):
        result = self.check_sqli_error(self.s, "http://x/item", "id", "GET")
        self.assertIsNotNone(result)
        self.assertEqual(result[0], "MySQL")
        self.assertGreaterEqual(result[1], 1)

    def test_sqli_error_clean(self):
        self.assertIsNone(self.check_sqli_error(self.s, "http://x/user", "id", "GET"))

    def test_sqli_boolean(self):
        self.assertGreater(self.check_sqli_boolean(self.s, "http://x/user", "id", "GET", "1"), 0)

    def test_sqli_boolean_reflected_fp_avoided(self):
        self.assertEqual(self.check_sqli_boolean(self.s, "http://x/plain", "id", "GET", "1"), 0)

    def test_sqli_union(self):
        result = self.check_sqli_union(self.s, "http://x/union", "id", "GET")
        self.assertIsNotNone(result)
        self.assertEqual(result[0], 2)

    def test_sqli_union_reflected_fp_avoided(self):
        self.assertIsNone(self.check_sqli_union(self.s, "http://x/plain", "id", "GET"))

    def test_find_params_forms_and_links(self):
        from reconspider import find_params
        class R:
            status_code = 200
            text = ("<form action='/login' method='POST'>"
                    "<input name='username'><input type='submit'>"
                    "</form>"
                    "<a href='/item?id=1'>item</a>")
        class S:
            def get(self, url, **kw):
                return R()
        params = find_params("http://x", [("/", 200, "?", "")], S())
        keys = [(p["url"], p["param"], p["method"]) for p in params]
        self.assertIn(("http://x/item", "id", "GET"), keys)
        self.assertIn(("http://x/login", "username", "POST"), keys)

    def test_find_params_captures_hidden_csrf(self):
        from reconspider import find_params
        class R:
            status_code = 200
            text = ("<form action='/login' method='POST'>"
                    "<input type='hidden' name='csrf' value='tok123'>"
                    "<input name='username'></form>")
        class S:
            def get(self, url, **kw):
                return R()
        params = find_params("http://x", [("/", 200, "?", "")], S())
        login = [p for p in params if p["param"] == "username"][0]
        self.assertEqual(login["static"].get("csrf"), "tok123")

    def test_open_redirect_detected(self):
        from reconspider import check_open_redirect
        class R:
            status_code = 302
            text = ""
            headers = {"Location": "https://evil.com"}
        class S:
            def get(self, url, **kw): return R()
            def post(self, url, **kw): return R()
        result = check_open_redirect(S(), "http://x/redirect?url=x", "url", "GET")
        self.assertIsNotNone(result)
        self.assertIn("evil.com", result[1])

    def test_open_redirect_safe(self):
        from reconspider import check_open_redirect
        class R:
            status_code = 200
            text = ""
            headers = {}
        class S:
            def get(self, url, **kw): return R()
            def post(self, url, **kw): return R()
        result = check_open_redirect(S(), "http://x/safe/redirect?url=x", "url", "GET")
        self.assertIsNone(result)

    def test_ssrf_detected(self):
        from reconspider import check_ssrf
        class Baseline:
            status_code = 200; text = "External"; content = b"External"
        class Internal:
            status_code = 200; text = "Internal " + "x" * 600
            content = b"Internal " + b"x" * 600
        class S:
            def get(self, url, **kw):
                if "doesnotexist" in url: return Baseline()
                return Internal()
            def post(self, url, **kw):
                if "doesnotexist" in url: return Baseline()
                return Internal()
        result = check_ssrf(S(), "http://x/ssrf?url=x", "url", "GET")
        self.assertIsNotNone(result)
        self.assertIn("loopback", result[1])

    def test_default_creds_detected(self):
        from reconspider import check_login_forms
        class R:
            status_code = 200
            text = ("<form method='POST' action='/admin/login'>"
                    "<input name='username'><input type='password' name='password'>"
                    "<input type='submit'></form>")
        class S:
            def get(self, url, **kw):
                r = R(); return r
            def post(self, url, data={}, **kw):
                class R2: status_code = 200; text = ""
                r2 = R2()
                if data.get("username") == "admin" and data.get("password") == "admin":
                    r2.text = "<p>Welcome admin</p>"
                else:
                    r2.text = "<p>Invalid</p>"
                return r2
        result = check_login_forms("http://x", S())
        self.assertTrue(len(result) > 0)
        self.assertEqual(result[0]["user"], "admin")

    def test_custom_payloads_loaded(self):
        from reconspider import load_custom_payloads
        import tempfile, os
        f = tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False)
        f.write("# custom payloads\n<p onclick=alert(1)>x</p>\n<p onmouseover=alert(1)>y</p>\n")
        f.close()
        payloads = load_custom_payloads(f.name)
        os.unlink(f.name)
        self.assertEqual(len(payloads), 2)
        self.assertEqual(payloads[0], ("custom", "<p onclick=alert(1)>x</p>"))


class TestAutoDetect(unittest.TestCase):
    def test_auto_detect_defaults(self):
        from reconspider import Pathfinder
        pf = Pathfinder("https://example.com")
        self.assertFalse(pf._no_vuln)
        self.assertFalse(pf._no_login)
        self.assertFalse(pf._no_nmap)
        self.assertFalse(pf._found_login_form)
        self.assertFalse(pf._dork_full)

    def test_discover_detects_login_form(self):
        from reconspider import Pathfinder
        class FakeResp:
            text = ("<html><form action='/login' method='post'>"
                    "<input name='user'><input type='password' name='pass'>"
                    "</form></html>")
        pf = Pathfinder("https://example.com")
        pf._get = lambda path: FakeResp()
        pf.discover_from_page("/")
        self.assertTrue(pf._found_login_form)

    def test_discover_no_login_form(self):
        from reconspider import Pathfinder
        class FakeResp:
            text = "<html><p>no forms here</p></html>"
        pf = Pathfinder("https://example.com")
        pf._get = lambda path: FakeResp()
        pf.discover_from_page("/")
        self.assertFalse(pf._found_login_form)

    def test_detect_vulns_accepts_pretargets(self):
        from reconspider import detect_vulns
        targets = [{"url": "http://x/search", "param": "q", "method": "GET",
                    "value": "hi", "static": {}}]
        vulns = detect_vulns("http://x", [("/search", 200, "?", "")],
                             FakeVulnSession(), targets=targets)
        types = [v["type"] for v in vulns]
        self.assertIn("XSS", types)
        self.assertNotIn("DEFAULT-CREDS", types)

    def test_check_login_forms_extra_pages(self):
        from reconspider import check_login_forms
        class R:
            status_code = 200
            text = ("<form method='POST' action='/custom/login'>"
                    "<input name='username'><input type='password' name='password'>"
                    "<input type='submit'></form>")
        class S:
            def get(self, url, **kw):
                return R()
            def post(self, url, data={}, **kw):
                class R2:
                    status_code = 200
                    text = ""
                r2 = R2()
                if data.get("username") == "admin" and data.get("password") == "admin":
                    r2.text = "<p>Welcome admin</p>"
                else:
                    r2.text = "<p>Invalid</p>"
                return r2
        result = check_login_forms("http://x", S(), extra_pages=["/custom/login"])
        self.assertTrue(len(result) > 0)
        self.assertIn("http://x/custom/login", [r["url"] for r in result])


if __name__ == "__main__":
    unittest.main()
