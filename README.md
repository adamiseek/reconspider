# pathfinder

Wordlist-free directory and content discovery. No hardcoded paths — it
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
- **Path mutation** — every discovered path gets variants: `.bak`, `.old`,
  `.php`, `.sql`, `.zip`, `.swp`, `~`, sibling files, parent directories
- **Recursive** — follows new links up to configurable depth
- **Rate limiting** — configurable requests/second (default 10)
- JSON report output
- Only `requests` needed — no API keys

## Usage

```sh
# basic scan — that's all you need
python3 pathfinder.py -u https://example.com

# scan by IP — pathfinder reverse-resolves and prints the domain
python3 pathfinder.py -u http://192.168.1.10

# deeper crawl, more threads
python3 pathfinder.py -u https://example.com -d 5 -t 20

# slow and stealthy
python3 pathfinder.py -u https://example.com -r 2

# show all status codes (default: only 200/403)
python3 pathfinder.py -u https://example.com -v

# extra discovery: search-engine dorking + port scan
python3 pathfinder.py -u https://example.com --dork --scan-ports

# JSON output
python3 pathfinder.py -u https://example.com --json
```

Default settings (depth 3, 10 threads, 10 req/s) are tuned for a quick but
useful scan — just pass `-u` and go.

## How it works

1. **Seed** — checks `/robots.txt`, `/sitemap.xml`, and common sensitive paths
2. **Crawl** — GETs each discovered page, extracts links from HTML `href`/`src`,
   `fetch()` calls in inline JS, linked `.js` files (Express routes, React/Vue
   Router paths)
3. **Fingerprint** — checks headers and HTML for tech signatures (WordPress,
   Laravel, Django, Spring, etc.), then generates framework-specific paths
4. **Mutate** — takes every discovered path and creates variants with different
   extensions and sibling files
5. **Check** — HEAD-requests all candidates, reports status codes

## Example output

```
  pathfinder — 23 paths discovered (tech: wordpress)
  --------------------------------------------------------
    [!] 200 /admin/ (4321b)
    [!] 200 /wp-login.php (2100b)
    [-] 403 /.env (0b)
    [~] 301 /uploads/ → /uploads/index.html

  [+] Accessible: 5
      /admin/
      /wp-login.php
      /uploads/
      /config.bak
      /backup.sql
```

## Requirements

Python 3.8+ and `requests`:

```sh
pip install requests
```

## Tests

```sh
python3 -m unittest test_pathfinder -v
```

## Roadmap

- [ ] JS source map parsing for compiled route discovery
- [ ] GraphQL schema introspection paths
- [ ] Response body fingerprinting (error pages → custom 404 detection)
- [ ] Diff two runs to spot new content over time
- [ ] HEAD fallback to GET when HEAD is blocked

## Legal

Use on systems you own or are authorized to test. This tool requests real
paths on a live server — it is noisy by nature.
