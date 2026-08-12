#!/usr/bin/env python3
"""
pathfinder — wordlist-free directory and content discovery.

Crawls the target to learn its own structure, then fuzzes based on what it
finds. Extracts links from HTML/JS/CSS, parses robots.txt and sitemap.xml,
fingerprints the tech stack to generate framework-specific paths, and mutates
every discovered path with common extensions and traversal patterns.

No wordlists. No hardcoded paths. It builds its own from the target.

DISCLAIMER: Use on systems you own or are authorized to test. This tool
requests real paths on a live server — it is noisy by nature.
"""

import argparse
import json
import re
import sys
import time
import urllib.parse
from collections import deque
from concurrent.futures import ThreadPoolExecutor, as_completed
from threading import Lock

try:
    import requests
except ImportError:
    sys.exit("[-] Missing dependency: pip install requests")

PROG = "pathfinder"
VERSION = "0.1.0"
UA = "pathfinder/0.1 (research; authorized use only)"

# ----------------------------------------------------------- tech stacks

TECH_PATHS = {
    "wordpress": [
        "/wp-admin/", "/wp-login.php", "/wp-content/uploads/",
        "/wp-content/plugins/", "/wp-includes/", "/xmlrpc.php",
        "/wp-json/wp/v2/users", "/wp-json/wp/v2/posts",
        "/wp-cron.php", "/readme.html", "/license.txt",
    ],
    "laravel": [
        "/.env", "/storage/logs/laravel.log", "/telescope",
        "/horizon", "/.git/config", "/config/app.php",
    ],
    "drupal": [
        "/core/", "/modules/", "/sites/default/settings.php",
        "/CHANGELOG.txt", "/user/login", "/admin/content",
    ],
    "joomla": [
        "/administrator/", "/configuration.php~", "/components/",
        "/modules/", "/templates/", "/language/",
    ],
    "django": [
        "/admin/", "/static/admin/", "/__debug__/",
        "/api/", "/swagger/", "/redoc/",
    ],
    "nextjs": [
        "/_next/data/", "/_next/static/", "/api/health",
        "/.next/", "/next.config.js",
    ],
    "spring": [
        "/actuator", "/actuator/env", "/actuator/health",
        "/swagger-ui.html", "/v2/api-docs", "/jolokia/",
    ],
    "nginx_default": [
        "/server-status", "/server-info",
    ],
    "apache_default": [
        "/server-status", "/server-info", "/.htaccess",
        "/.htpasswd",
    ],
}

TECH_SIGNS = {
    "wordpress": [r"wp-content", r"wp-includes", r"wordpress", r"wp-json"],
    "laravel": [r"laravel", r"csrf-token", r"XSRF-TOKEN"],
    "drupal": [r"drupal", r"Drupal\.settings", r"sites/default"],
    "joomla": [r"joomla", r"/administrator/", r"com_content"],
    "django": [r"csrfmiddlewaretoken", r"django", r"admin/"],
    "nextjs": [r"_next", r"__NEXT_DATA__", r"next"],
    "spring": [r"spring", r"Whitelabel Error", r"actuator"],
}

EXTENSIONS = ["", ".bak", ".old", ".php", ".html", ".txt", ".json",
              ".xml", ".zip", ".tar.gz", ".sql", ".log", ".conf",
              ".swp", "~", ".orig"]

# ----------------------------------------------------------- discovery

def extract_links(html, base_url):
    """Pull internal paths from HTML attributes and inline content."""
    parsed = urllib.parse.urlparse(base_url)
    base_domain = parsed.netloc
    paths = set()

    # href, src, action, data-* attributes
    for m in re.finditer(r'(?:href|src|action|data-[a-z]+)=["\']([^"\'#]+)', html):
        url = m.group(1)
        u = urllib.parse.urlparse(url)
        if u.netloc and u.netloc != base_domain:
            continue
        path = u.path or "/"
        paths.add(path)

    # inline JS: fetch(), XMLHttpRequest, route strings
    for m in re.finditer(r'''(?:fetch|get|post|put|delete|patch)\s*\(\s*['"`]([^'"`\s]+)''', html, re.I):
        p = urllib.parse.urlparse(m.group(1))
        if p.path:
            paths.add(p.path)

    # API-style paths in quotes
    for m in re.finditer(r'''['"`](\/(?:api|v[0-9]|graphql|rest)[\/][^'"`\s]{2,})['"`]''', html):
        paths.add(m.group(1))

    return paths


def extract_js_routes(js_text):
    """Extract route definitions from JavaScript source."""
    paths = set()
    # Express/Koa route definitions: app.get('/path', ...)
    for m in re.finditer(r'''(?:app|router)\.(?:get|post|put|delete|patch|use)\s*\(\s*['"`]([^'"`]+)''', js_text):
        paths.add(m.group(1))
    # React Router: path: '/path' or element={<Component />}
    for m in re.finditer(r'''path:\s*['"`]([^'"`]+)''', js_text):
        if m.group(1).startswith("/"):
            paths.add(m.group(1))
    # Vue Router: path: '/path'
    for m in re.finditer(r'''path\s*:\s*['"`]([^'"`]+)''', js_text):
        if m.group(1).startswith("/"):
            paths.add(m.group(1))
    return paths


def parse_robots(base_url):
    """Parse robots.txt for disallowed paths."""
    paths = set()
    try:
        r = requests.get(f"{base_url}/robots.txt", headers={"User-Agent": UA},
                         timeout=8, verify=False, allow_redirects=True)
        if r.status_code == 200:
            for m in re.finditer(r'(?:Disallow|Allow):\s*(\S+)', r.text):
                path = m.group(1)
                if path and path != "/":
                    paths.add(path)
                    # also try the parent directory
                    parts = path.rstrip("/").rsplit("/", 1)
                    if len(parts) > 1:
                        paths.add(parts[0] + "/")
    except Exception:
        pass
    return paths


def parse_sitemap(base_url):
    """Parse sitemap.xml for all URLs."""
    paths = set()
    for suffix in ("/sitemap.xml", "/sitemap_index.xml"):
        try:
            r = requests.get(f"{base_url}{suffix}", headers={"User-Agent": UA},
                             timeout=8, verify=False, allow_redirects=True)
            if r.status_code == 200:
                for m in re.finditer(r'<loc>([^<]+)</loc>', r.text):
                    u = urllib.parse.urlparse(m.group(1))
                    if u.path:
                        paths.add(u.path)
        except Exception:
            continue
    return paths


def fingerprint_tech(response, html=""):
    """Detect the tech stack from headers, HTML, and known signatures."""
    detected = set()
    headers_text = str(response.headers).lower()
    body = (headers_text + " " + html[:50000].lower())

    for tech, patterns in TECH_SIGNS.items():
        for pat in patterns:
            if re.search(pat, body, re.I):
                detected.add(tech)
                break

    server = (response.headers.get("Server") or "").lower()
    if "nginx" in server:
        detected.add("nginx_default")
    elif "apache" in server:
        detected.add("apache_default")

    return detected


def check_path(base_url, path, session):
    """HEAD request to check if a path exists. Returns (path, status, size)."""
    url = base_url.rstrip("/") + path
    try:
        r = session.head(url, headers={"User-Agent": UA}, timeout=6,
                         verify=False, allow_redirects=False)
        if r.status_code in (200, 201, 301, 302, 307, 308, 403):
            return (path, r.status_code, r.headers.get("Content-Length", "?"))
    except Exception:
        pass
    return None


# --------------------------------------------------------------- fuzzer

class Pathfinder:
    def __init__(self, base_url, max_depth=3, threads=10, rate=10, timeout=8):
        self.base_url = base_url.rstrip("/")
        self.max_depth = max_depth
        self.threads = threads
        self.rate = rate
        self.timeout = timeout
        self.visited = set()
        self.found = []
        self.found_lock = Lock()
        self.session = requests.Session()
        self.session.verify = False
        self.session.headers.update({"User-Agent": UA})
        self.delay = 1.0 / rate if rate > 0 else 0
        self.last_request = 0
        self.crawl_count = 0
        self._crawled = set()

    def _throttle(self):
        elapsed = time.time() - self.last_request
        if elapsed < self.delay:
            time.sleep(self.delay - elapsed)
        self.last_request = time.time()

    def _get(self, path):
        self._throttle()
        try:
            r = self.session.get(
                self.base_url + path,
                timeout=self.timeout,
                allow_redirects=True,
            )
            self.crawl_count += 1
            return r
        except Exception:
            return None

    def _check(self, path):
        if path in self.visited:
            return None
        self.visited.add(path)
        self._throttle()
        return check_path(self.base_url, path, self.session)

    def discover_from_page(self, path):
        """Crawl a page, extract links and tech info."""
        r = self._get(path)
        if not r:
            return set()
        html = r.text
        links = extract_links(html, self.base_url + path)
        # also check linked JS files
        js_urls = re.findall(r'src=["\']([^"\']+\.js[^"\']*)', html)
        for js_url in js_urls:
            u = urllib.parse.urlparse(js_url)
            js_path = u.path
            if js_path and js_path not in self.visited:
                self.visited.add(js_path)
                jr = self._get(js_path)
                if jr:
                    links |= extract_js_routes(jr.text)
                    links |= extract_links(jr.text, self.base_url + js_path)
        return links

def mutate(path):
    """Generate mutated versions of a discovered path."""
    mutations = set()
    base = path.rstrip("/")
    parent = base.rsplit("/", 1)[0] + "/" if "/" in base else "/"

    # extension mutations on the file itself
    if "." not in base.split("/")[-1]:
        for ext in EXTENSIONS[1:]:
            mutations.add(base + ext)
    else:
        for ext in EXTENSIONS[1:]:
            mutations.add(base.rsplit(".", 1)[0] + ext)

    # directory listing of parent
    mutations.add(parent)

    # common sibling files
    name = base.split("/")[-1].split(".")[0] if base.split("/")[-1] else ""
    if name:
        for ext in [".bak", ".old", ".sql", ".zip", ".log", ".txt",
                    ".orig", ".swp", "~", ".php", ".conf"]:
            mutations.add(parent + name + ext)

    return mutations

    def run(self):
        """Main discovery loop."""
        print(f"\n[*] Target: {self.base_url}")
        print(f"[*] Max depth: {self.max_depth}, Threads: {self.threads}, Rate: {self.rate}/s\n")

        # Phase 1: Seed from standard endpoints
        seeds = {"/robots.txt", "/sitemap.xml", "/.env", "/.git/config",
                 "/.git/HEAD", "/favicon.ico", "/crossdomain.xml",
                 "/sitemap_index.xml", "/wp-login.php", "/.htaccess"}

        # Phase 2: Seed from robots.txt + sitemap
        print("[*] Phase 1: Parsing robots.txt and sitemap...")
        seeds |= parse_robots(self.base_url)
        seeds |= parse_sitemap(self.base_url)
        print(f"[+] {len(seeds)} seed paths from standard endpoints")

        # Phase 3: Check seeds
        print("[*] Phase 2: Checking seed paths...")
        found_seeds = self._check_batch(seeds)
        print(f"[+] {len(found_seeds)} paths found from seeds")

        # Phase 4: Crawl found pages and extract tech
        print("[*] Phase 3: Crawling discovered pages...")
        all_paths = set(seeds)
        tech = set()

        for depth in range(self.max_depth):
            new_paths = set()
            to_crawl = [p for p in found_seeds if p not in self._crawled]
            print(f"    depth {depth + 1}: crawling {len(to_crawl)} pages...")

            with ThreadPoolExecutor(max_workers=self.threads) as pool:
                futures = {pool.submit(self.discover_from_page, p): p for p in to_crawl[:50]}
                for fut in as_completed(futures):
                    try:
                        links = fut.result()
                        new_paths |= links
                    except Exception:
                        pass
                    self._crawled.add(futures[fut])

            # fingerprint tech from crawled pages
            for p in list(self._crawled)[:20]:
                r = self._get(p)
                if r:
                    tech |= fingerprint_tech(r, r.text)

            all_paths |= new_paths
            print(f"    found {len(new_paths)} new paths, tech: {', '.join(sorted(tech)) or 'unknown'}")

            if not new_paths:
                break

        # Phase 5: Generate tech-specific paths
        print("[*] Phase 4: Generating framework-specific paths...")
        tech_paths = set()
        for t in tech:
            if t in TECH_PATHS:
                tech_paths |= set(TECH_PATHS[t])
        print(f"[+] {len(tech_paths)} paths from detected tech: {', '.join(sorted(tech)) or 'none'}")

        # Phase 6: Mutate all discovered paths
        print("[*] Phase 5: Mutating discovered paths...")
        mutations = set()
        for p in all_paths | set(found_seeds):
            mutations |= mutate(p)
        mutations |= tech_paths
        print(f"[+] {len(mutations)} paths to check after mutation")

        # Phase 7: Check all mutations
        print("[*] Phase 6: Checking mutations...")
        found_mutations = self._check_batch(mutations)
        print(f"[+] {len(found_mutations)} additional paths found")

        return sorted(set(found_seeds) | set(found_mutations), key=lambda x: x[0]), sorted(tech)

    def _check_batch(self, paths):
        results = []
        to_check = [p for p in paths if p not in self.visited]
        with ThreadPoolExecutor(max_workers=self.threads) as pool:
            futures = {pool.submit(self._check, p): p for p in to_check}
            for fut in as_completed(futures):
                result = fut.result()
                if result:
                    results.append(result)
                    with self.found_lock:
                        self.found.append(result)
        return results


# ------------------------------------------------------------------ report

def render(results, tech, verbose=False):
    print(f"\n  pathfinder — {len(results)} paths discovered"
          f" (tech: {', '.join(tech) or 'unknown'})")
    print("  " + "-" * 56)

    by_status = {}
    for path, status, size in results:
        by_status.setdefault(status, []).append((path, size))

    for status in sorted(by_status.keys()):
        items = by_status[status]
        marker = "!" if status in (200, 201) else "~" if status in (301, 302, 307, 308) else "-"
        for path, size in sorted(items):
            sz = f" ({size}b)" if size != "?" else ""
            if verbose or status in (200, 201, 403):
                print(f"    [{marker}] {status} {path}{sz}")

    # summary
    interesting = [p for p, s, _ in results if s in (200, 201, 403)]
    redirects = [p for p, s, _ in results if s in (301, 302, 307, 308)]
    if interesting:
        print(f"\n  [+] Accessible: {len(interesting)}")
        for p in sorted(interesting):
            print(f"      {p}")
    if redirects:
        print(f"  [~] Redirects: {len(redirects)}")


# ------------------------------------------------------------------ main

def main():
    parser = argparse.ArgumentParser(
        prog=PROG,
        description="pathfinder — wordlist-free directory and content discovery.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("url", help="target URL (e.g. https://example.com)")
    parser.add_argument("-d", "--depth", type=int, default=3,
                        help="max crawl recursion depth")
    parser.add_argument("-t", "--threads", type=int, default=10,
                        help="concurrent threads")
    parser.add_argument("-r", "--rate", type=int, default=10,
                        help="requests per second (0 = unlimited)")
    parser.add_argument("--timeout", type=int, default=8,
                        help="per-request timeout in seconds")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="show all status codes (default: only 200/403)")
    parser.add_argument("--json", action="store_true",
                        help="emit JSON report")
    parser.add_argument("-o", "--output", default="pathfinder-report.json",
                        help="output file for JSON report")
    args = parser.parse_args()

    base_url = args.url.rstrip("/")
    if not base_url.startswith(("http://", "https://")):
        base_url = "http://" + base_url

    print(r"""
  ___  __  ________   ______ _   _ _____ _   _ ______ _____
 |__ \ |  |/  ____\ \ / /_   _| \ | |_   _| \ | |  ____/ ____|
    ) \|  | (___  \ V /  | | |  \| | | | |  \| | |__ | (___
   /  \   |\___ \  > <   | | | . ` | | | | . ` |  __| \___ \
  / /\ \  |____) / . \  _| |_| |\  |_| |_| |\  | |____ ____) |
 /_/  \_\ |_____/_/ \_\|_____|_| \_|_____|_| \_|______|_____/
    """)

    pf = Pathfinder(base_url, args.depth, args.threads, args.rate, args.timeout)

    try:
        results, tech = pf.run()
    except KeyboardInterrupt:
        results, tech = pf.found, []
        print("\n[-] Interrupted — showing partial results")

    if args.json:
        report = {
            "target": base_url,
            "paths_found": len(results),
            "tech": tech,
            "results": [{"path": p, "status": s, "size": sz} for p, s, sz in results],
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "requests_made": pf.crawl_count,
        }
        with open(args.output, "w") as f:
            json.dump(report, f, indent=2)
        print(f"\n[*] JSON report saved to {args.output}")
    else:
        render(results, tech, args.verbose)

    print(f"\n[*] Requests made: {pf.crawl_count}")
    print("[*] Paths only — verify manually before acting on anything.")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[-] Interrupted.")
        sys.exit(130)
