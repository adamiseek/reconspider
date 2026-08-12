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


if __name__ == "__main__":
    unittest.main()
