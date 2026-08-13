#!/usr/bin/env python3
"""Tests for pathfinder — run with: python3 -m unittest test_pathfinder"""

import unittest
import sys
sys.path.insert(0, ".")

from pathfinder import extract_links, extract_js_routes, parse_robots, mutate, TECH_PATHS, TECH_SIGNS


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
        from pathfinder import check_path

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
        from pathfinder import check_path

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
        from pathfinder import check_path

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
        from pathfinder import Pathfinder
        pf = Pathfinder("https://example.com", cookie="sessionid=abc123; theme=dark")
        self.assertEqual(pf.session.cookies.get("sessionid"), "abc123")
        self.assertEqual(pf.session.cookies.get("theme"), "dark")

    def test_basic_auth_parsed(self):
        from pathfinder import Pathfinder
        pf = Pathfinder("https://example.com", auth="admin:s3cret")
        self.assertEqual(pf.session.auth, ("admin", "s3cret"))

    def test_host_header_set(self):
        from pathfinder import Pathfinder
        pf = Pathfinder("http://1.2.3.4", host_header="example.com")
        self.assertEqual(pf.session.headers.get("Host"), "example.com")


if __name__ == "__main__":
    unittest.main()
