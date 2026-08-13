# reconspider

Wordlist-free web recon and vulnerability scanner. No hardcoded paths — it
builds its own from the target.

Crawls the site to learn its structure, then fuzzes based on what it finds.
Extracts links from HTML/JS/CSS, parses robots.txt and sitemap.xml,
fingerprints the tech stack to generate framework-specific paths, and mutates
every discovered path with common extensions and traversal patterns.

## Features

- **Zero wordlists** — generates candidates from the target itself
- **Crawl-and-learn** — extracts internal links from HTML, fetches linked JS
  files and pulls route definitions from them
- **robots.txt + sitemap.xml** parsing for seed paths
- **Tech fingerprinting** — detects WordPress, Laravel, Django, Drupal, Spring,
  Next.js, Joomla from headers and HTML, then generates framework-specific paths
- **404 fingerprinting** — learns the target's 404 page and filters out
  false positives before checking
- **Page titles** — every 200/201/403 hit gets its `<title>` fetched so you
  can triage results without opening each URL (disable with `--no-title`)
- **HEAD→GET fallback** — uses fast HEAD requests, falls back to GET when a
  server blocks HEAD
- **SPA catch-all filtering** — detects single-page-apps that return 200 for
  every path and de-duplicates them (disable with `--no-dedup`)
- **Session support** — authenticated scans with `--cookie` and basic auth
  via `--auth`
- **Host header override** (`--host`) — scan an IP while targeting a
  virtual-hosted site
- **Path mutation** — every discovered path gets variants: `.bak`, `.old`,
  `.php`, `.sql`, `.zip`, `.swp`, `~`, sibling files, parent directories
- **Recursive directory exploitation** — expands found directories with
  nested path guesses up to a configurable depth
- **Search dorking** (`--dork`) — queries search engines for indexed pages of
  the target
- **Open port scan** — top 26 ports always scanned automatically; `--scan-ports`
  for full TCP scan; `--nmap` for nmap-powered scanning with service versions
- **Banner grabbing** — grabs service banners on open ports for version detection
  (SSH, FTP, SMTP, HTTP, MySQL, etc.)
- **Sensitive file detection** — checks 80+ paths across 8 categories:
  env (`.env`, `.env.local`), git (`.git/HEAD`, `.git/config`), config
  (`wp-config.php.bak`, `settings.py`), backup (`dump.sql`, `backup.zip`),
  ssh (`.ssh/id_rsa`), debug (`phpinfo.php`, `server-status`), logs
  (`access.log`, `debug.log`), and source (`README.md`, `Dockerfile`)
- **Vulnerability detection** (`--vuln`) — finds parameters from query links
  and forms (POST + CSRF-token aware), then tests for reflected **XSS**
  (tag/attribute/script contexts), **SQLi** (error-based, boolean-blind,
  UNION-based, time-based), **open redirect** (Location header reflection),
  **SSRF** (internal URL acceptance), and **default credentials** on login
  forms. Findings are **confirmed** with multiple independent payloads
- **Custom payloads** (`--payloads file.txt`) — add your own XSS payloads
  to the built-in set
- **HTML report** (`--html report.html`) — generates a styled, self-contained
  HTML report with severity-colored vuln table
- **IP/domain resolution** — given an IP it reverse-resolves and prints the
  domain; given a domain it prints the resolved IP
- **Rate limiting** — configurable requests/second (default 10)
- **JSON report output** (`--json`)
- Only `requests` needed — no API keys

## Usage

```sh
# basic scan — that's all you need
python3 reconspider.py -u https://example.com

# scan by IP — reconspider reverse-resolves and prints the domain
python3 reconspider.py -u http://192.168.1.10

# deeper crawl, more threads
python3 reconspider.py -u https://example.com -d 5 -t 20

# slow and stealthy
python3 reconspider.py -u https://example.com -r 2

# show all status codes (default: only 200/403)
python3 reconspider.py -u https://example.com -v

# extra discovery: search-engine dorking + port scan
python3 reconspider.py -u https://example.com --dork --scan-ports

# disable SPA catch-all dedup (if the filter is hiding real content)
python3 reconspider.py -u https://example.com --no-dedup

# authenticated scan (cookie + basic auth)
python3 reconspider.py -u https://example.com --cookie "sessionid=abc123" --auth "admin:s3cret"

# scan IPs of virtual-hosted sites (Host header override)
python3 reconspider.py -u http://1.2.3.4 --host example.com

# vulnerability scan: XSS, SQLi, open redirect, SSRF, default creds
python3 reconspider.py -u https://example.com --vuln

# login form default credential testing
python3 reconspider.py -u https://example.com --login

# add custom XSS payloads from file
python3 reconspider.py -u https://example.com --vuln --payloads my_payloads.txt

# generate HTML report
python3 reconspider.py -u https://example.com --vuln --html report.html

# skip <title> lookups (fewer requests)
python3 reconspider.py -u https://example.com --no-title

# JSON report (default file: reconspider-report.json)
python3 reconspider.py -u https://example.com --json -o report.json
```

### All options

| Flag | Default | Description |
|------|---------|-------------|
| `-u, --url` | required | Target URL or IP (scheme optional, `http://` assumed) |
| `-d, --depth` | 3 | Max crawl recursion depth |
| `-t, --threads` | 10 | Concurrent threads |
| `-r, --rate` | 10 | Requests per second (0 = unlimited) |
| `--timeout` | 8 | Per-request timeout in seconds |
| `-v, --verbose` | off | Show all status codes (default: only 200/403) |
| `--dork` | off | Search engines to find indexed pages |
| `--scan-ports` | off | Full TCP port scan (top ports always run) |
| `--nmap` | off | Use nmap for port scanning (requires nmap installed) |
| `--no-dedup` | off | Disable SPA catch-all filtering |
| `--vuln` | off | Scan discovered params for XSS, SQLi, open redirect, SSRF |
| `--login` | off | Test login forms for default credentials |
| `--payloads` | — | File with custom XSS payloads (one per line) |
| `--no-title` | off | Skip `<title>` lookups (fewer requests) |
| `--cookie` | — | Session cookie(s), e.g. `sessionid=abc123; theme=dark` |
| `--auth` | — | HTTP basic auth `user:pass` |
| `--host` | — | Override Host header (scan IPs of vhost sites) |
| `--json` | off | Emit JSON report |
| `--html` | — | Emit HTML report to FILE |
| `-o, --output` | `reconspider-report.json` | JSON report output file |

Default settings (depth 3, 10 threads, 10 req/s) are tuned for a quick but
useful scan — just pass `-u` and go.

## How it works

1. **Resolve** — reverse-resolves IPs, resolves domains, prints the target
2. **Seed** — checks `/robots.txt`, `/sitemap.xml`, and common sensitive paths
3. **Crawl** — GETs each discovered page, extracts links from HTML `href`/`src`,
   `fetch()` calls in inline JS, linked `.js` files (Express routes, React/Vue
   Router paths)
4. **Fingerprint** — checks headers and HTML for tech signatures (WordPress,
   Laravel, Django, Spring, etc.), then generates framework-specific paths
5. **404 fingerprint** — learns the target's 404 page and filters false
   positives; detects SPA catch-alls that return 200 for everything
6. **Mutate** — takes every discovered path and creates variants with different
   extensions and sibling files
7. **Check** — requests all candidates, reports status codes and page titles
8. **Vuln scan** (`--vuln`) — collects parameters from query links and forms
   (carrying CSRF tokens), tests each for reflected XSS, SQLi
   (error / boolean / UNION / time), open redirect, SSRF, and default
   credentials on login forms — confirms findings with independent payloads
9. **Extras** — optional search dorking and open port scan

## Example output

```
  reconspider — 23 paths discovered (tech: wordpress)
  --------------------------------------------------------
    [!] 200 /admin/ (4321b) — Log In
    [!] 200 /wp-login.php (2100b) — Log In ‹ Example Blog
    [-] 403 /.env (0b)
    [~] 301 /uploads/ → /uploads/index.html
    [!] 200 /backup.sql (1024b)

  [+] Accessible: 5
      /admin/
      /wp-login.php
      /uploads/
      /config.bak
      /backup.sql

  [VULNERABILITIES]        (with --vuln)
    [DEFAULT-CREDS] http://host/admin/login (default credentials: admin:admin)
    [SQLi]           http://host/item?id= (error-based (MySQL, 5 probes))
    [SQLi]           http://host/union?id= (UNION-based (2 columns))
    [REDIRECT]       http://host/redirect?url= (open redirect)
    [XSS]            http://host/search?q= (reflected 10 payloads)
```

## Requirements

Python 3.8+ and `requests`:

```sh
pip install requests
```

## Tests

```sh
python3 -m unittest test_reconspider -v
```

## Roadmap

- [ ] JS source map parsing for compiled route discovery
- [ ] GraphQL schema introspection paths
- [ ] Diff two runs to spot new content over time
- [ ] Response diffing per path (spot live content vs cached/default)

## Legal

Use on systems you own or are authorized to test. This tool requests real
paths on a live server — it is noisy by nature.
