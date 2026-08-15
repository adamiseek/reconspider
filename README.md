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
- **Search dorking** — lightweight Brave dorking auto-runs to find indexed
  pages; `--dork` runs the full Google + Brave sweep
- **Open port scan** — top 26 ports always scanned automatically; nmap is
  auto-detected on the PATH and used when available (disable with `--no-nmap`);
  `--scan-ports` for the full TCP scan
- **Banner grabbing** — grabs service banners on open ports for version detection
  (SSH, FTP, SMTP, HTTP, MySQL, etc.)
- **Sensitive file detection** — checks 80+ paths across 8 categories:
  env (`.env`, `.env.local`), git (`.git/HEAD`, `.git/config`), config
  (`wp-config.php.bak`, `settings.py`), backup (`dump.sql`, `backup.zip`),
  ssh (`.ssh/id_rsa`), debug (`phpinfo.php`, `server-status`), logs
  (`access.log`, `debug.log`), and source (`README.md`, `Dockerfile`)
- **Auto vulnerability detection** — no flag needed: when the crawl finds
  query-string params or forms it automatically tests for reflected **XSS**
  (tag/attribute/script contexts), **SQLi** (error-based, boolean-blind,
  UNION-based, time-based), **open redirect** (Location header reflection),
  and **SSRF** (internal URL acceptance). Targets with no params skip the phase
  entirely. Findings are **confirmed** with multiple independent payloads
- **Auto default-credential testing** — when a login form (password field) is
  discovered during the crawl, the tool automatically tests **default
  credentials** (`admin:admin`, `root:root`, etc.). Disable with `--no-login`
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
# auto-detects: dorking, nmap, vuln scan (XSS/SQLi/redirect/SSRF), default creds
python3 reconspider.py -u https://example.com

# scan by IP — reconspider reverse-resolves and prints the domain
python3 reconspider.py -u http://192.168.1.10

# deeper crawl, more threads
python3 reconspider.py -u https://example.com -d 5 -t 20

# slow and stealthy
python3 reconspider.py -u https://example.com -r 2

# show all status codes (default: only 200/403)
python3 reconspider.py -u https://example.com -v

# full search-engine dorking (lightweight Brave dork auto-runs by default)
python3 reconspider.py -u https://example.com --dork

# full TCP port scan (top ports always auto-run)
python3 reconspider.py -u https://example.com --scan-ports

# disable SPA catch-all dedup (if the filter is hiding real content)
python3 reconspider.py -u https://example.com --no-dedup

# authenticated scan (cookie + basic auth)
python3 reconspider.py -u https://example.com --cookie "sessionid=abc123" --auth "admin:s3cret"

# scan IPs of virtual-hosted sites (Host header override)
python3 reconspider.py -u http://1.2.3.4 --host example.com

# opt out of the auto phases (vuln scan, default creds, nmap, dorking)
python3 reconspider.py -u https://example.com --no-vuln --no-login --no-nmap --no-dork

# force a vuln / default-creds sweep even if nothing was auto-detected
python3 reconspider.py -u https://example.com --vuln --login

# add custom XSS payloads from file
python3 reconspider.py -u https://example.com --payloads my_payloads.txt

# generate HTML report
python3 reconspider.py -u https://example.com --html report.html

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
| `--dork` | off | Full Google + Brave dorking (lightweight Brave dork auto-runs) |
| `--scan-ports` | off | Full TCP port scan (top ports always auto-run) |
| `--no-nmap` | off | Never use nmap — always use the built-in scanner |
| `--no-dork` | off | Disable auto dorking entirely |
| `--no-dedup` | off | Disable SPA catch-all filtering |
| `--vuln` | off | Force vuln scan even if no injectable params detected (auto-runs by default when params exist) |
| `--login` | off | Force default-credential testing even if no login form detected (auto-runs by default) |
| `--no-vuln` | off | Disable auto vuln scanning (XSS, SQLi, redirect, SSRF) |
| `--no-login` | off | Disable auto default-credential testing |
| `--payloads` | — | File with custom XSS payloads (one per line) |
| `--no-title` | off | Skip `<title>` lookups (fewer requests) |
| `--cookie` | — | Session cookie(s), e.g. `sessionid=abc123; theme=dark` |
| `--auth` | — | HTTP basic auth `user:pass` |
| `--host` | — | Override Host header (scan IPs of vhost sites) |
| `--json` | off | Emit JSON report |
| `--html` | — | Emit HTML report to FILE |
| `-o, --output` | `reconspider-report.json` | JSON report output file |

Default settings (depth 3, 10 threads, 10 req/s) are tuned for a quick but
useful scan — just pass `-u` and go. The expensive phases auto-trigger only
when the scan finds a reason to run them (params, login forms, nmap present).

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
8. **Vuln scan** — auto-triggered: collects parameters from query links and
   forms (carrying CSRF tokens), and when any exist tests each for reflected
   XSS, SQLi (error / boolean / UNION / time), open redirect, and SSRF —
   confirming findings with independent payloads. Targets with no params skip
   this phase. Login forms (password fields) found during the crawl trigger
   default-credential testing automatically
9. **Extras** — lightweight Brave dorking auto-runs; nmap is auto-detected on
   the PATH and preferred for the port scan; all opt-out via `--no-dork`,
   `--no-nmap`, `--no-vuln`, `--no-login`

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

  [VULNERABILITIES]        (auto-detected — no flag needed)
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
