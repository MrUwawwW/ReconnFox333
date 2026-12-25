<p align="center">
  <img src="assets/logo.png" alt="ReconnFox333 Logo" width="180">
</p>

# ReconnFox333

Modular reconnaissance assessment suite for authorised pentest / bug bounty recon, written in **JavaScript (Node.js)** with **zero npm dependencies**.

It orchestrates a focused recon toolchain and produces status-aware TXT exports plus a self-contained HTML report with the ReconnFox333 branding.

| Stage | Module key | Tools | Purpose |
| --- | --- | --- | --- |
| 1. Subdomain enumeration | `subfinder` | `subfinder`, `assetfinder` | passive attack-surface discovery |
| 2. HTTP probing | `httpx` | `httpx` | live hosts, status, title, tech, redirects |
| 3. URL harvesting | `katana` | `katana`, `gau`, `waybackurls`, built-in robots/sitemap reader and HTML link fallback (+ `httpx` enrichment) | active crawl + historical, sitemap and native HTML URL discovery, external domains filtered |
| 4. Dorking | `dorking` | built-in search client (`duckduckgo` via Jina, `bing` fallback) | sensitive files, logs, secrets, config, auth, redirect, XSS, SQLi, command-injection, CSRF and broken-link dorks with true/FP/FN scoring |
| 5. Content discovery | `dirsearch` | `dirsearch` | path / backup / config discovery |
| 6. Sensitive grep | `grep_sensitive` | built-in HTTP client | live + crawled + dorked + dirsearch URLs, sensitive-file probes, secrets, params, high-signal paths and broken-link hijacking with true/FP/FN scoring |
| 7. TXT export | `export_txt` | built-in | status-aware TXT + optional curl commands |

```
Target -> subdomains -> live HTTP -> crawl -> dorking -> directories -> sensitive grep -> TXT/HTML report
```

The tool validates every binary, runs stages independently (a failing stage never stops the rest), saves raw tool output, supports resume, and renders a dark glassmorphism report that matches the logo.

---

## Requirements

- **Node.js 18+** (required)
- **Go 1.20+** (to install the Go recon tools)
- **Python 3** (for `dirsearch`)
- Windows, Linux or macOS

Check what you have:

```powershell
node .\reconfox.js --doctor
```

## Install

### Automatic (Windows)

```powershell
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

The script installs, **per-user (no admin needed)**: Node.js LTS (portable zip), Go (portable zip), `subfinder`, `assetfinder`, `httpx`, `katana`, `gau`, `waybackurls` (go install) and `dirsearch` (pip --user), then runs the doctor. Reopen the terminal afterwards so PATH changes are visible.

### Manual

```bash
# Node.js: https://nodejs.org  (or winget install OpenJS.NodeJS.LTS)

go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install github.com/tomnomnom/assetfinder@latest
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
go install github.com/projectdiscovery/katana/cmd/katana@latest
go install github.com/lc/gau/v2/cmd/gau@latest
go install github.com/tomnomnom/waybackurls@latest

pip install dirsearch
```

Make sure `%USERPROFILE%\go\bin` (Windows) or `~/go/bin` is on your `PATH`.

The project has **no npm install step** - it uses only the Node standard library.

---

## Web app (recommended)

ReconnFox333 runs as a **localhost web app** (default `http://localhost:3333`) with the PNG logo as the main brand and a live dashboard.

```powershell
# easiest: double-click start.bat
# keep that Command Prompt window open while you use the app

start.bat          # start the server in this window
start.bat 8080     # use a custom port

stop.bat           # stop the server (from this or another window)
```

`start.bat` runs the Node server **in the current Command Prompt window**, so live logs stay visible and `CTRL+C` stops it cleanly. It writes `.reconfox.pid`; `stop.bat` terminates that process tree (including any running recon tools) and falls back to finding the project's `server.js` if the PID file is stale. The web UI shows a green **ONLINE** badge when localhost is healthy and turns red **OFFLINE** if the server dies, so you always know the app is up.

### How the flow works

1. Type a target domain (e.g. `example.com`) in **New Assessment**.
2. Pick the stages (all selected by default) and optionally tune threads, timeouts, URL scope, dirsearch hosts, request delay, curl export and an exclude regex.
3. Press **Start Scan**. The server runs the CLI pipeline in the background and streams logs to the **Live Console** (SSE, no polling).
4. Subdomains, probed URLs, crawled URLs, dork results, directories, sensitive findings and exports are pulled automatically, then displayed live in the stage timeline and stat cards.
5. When it finishes, the generated HTML report is loaded **inside the web app** (and can be opened full-window). Every past scan is kept in **Scan History** with a one-click report.

The dashboard also shows per-tool readiness (`subfinder`, `assetfinder`, `httpx`, `katana`, `gau`, `waybackurls`, `dirsearch`) and a **refresh** button, so you can install tools and re-check without restarting.

### Web API (used by the UI)

| Method | Route | Purpose |
| --- | --- | --- |
| `GET` | `/api/health` | server online status, uptime, active scans |
| `GET` | `/api/tools` | toolchain availability (`?refresh=1` re-detects) |
| `GET` | `/api/scans` | scan history (memory + output workspace) |
| `POST` | `/api/scans` | start a scan: `{ "domain": "example.com", "stages": [], "delay": 200, "dirsLimit": 3, "dirsThreads": 20, "maxUrls": 20000, "withCurl": true }` |
| `GET` | `/api/scans/:id` | scan status, stages, stats, logs |
| `GET` | `/api/scans/:id/stream` | live logs/state via Server-Sent Events |
| `POST` | `/api/scans/:id/stop` | stop a running scan |
| `GET` | `/api/scans/:id/report` | generated HTML report |
| `GET` | `/api/artifacts?path=exports/<file>` | download an exported TXT file |

Change the port with `start.bat 8080`, `$env:PORT=8080; node server.js`, or `node server.js --port 8080`.

---

## CLI quick start

The same engine is usable headless:

```powershell
# full assessment, all stages
node .\reconfox.js -d example.com

# fast passive pass: subdomains + live probing
node .\reconfox.js -d example.com --stages subfinder,httpx

# crawl plus status-aware TXT exports with curl commands
node .\reconfox.js -d example.com --stages subfinder,httpx,katana,export_txt --with-curl --delay 200

# sensitive-file dorking, scope-filtered and probed with httpx
node .\reconfox.js -d example.com --stages subfinder,httpx,dorking,export_txt --with-curl

# dirsearch only on a specific live host
node .\reconfox.js -d example.com --stages dirsearch --dirs-host https://app.example.com

# resume a previous workspace (skips completed stages)
node .\reconfox.js --resume output\example.com\20260101-120000

# preview the report UI with fake data (no tools needed)
node .\scripts\demo-report.js
```

Open the generated `report.html` in a browser.

---

## Usage

```
reconfox -d <domain> [options]

TARGET
  -d, --domain <domain>        target domain
  -o, --output <dir>           workspace output directory (default ./output)
  -w, --workspace <name>       custom workspace folder name
      --resume <path>          resume an existing workspace

STAGES
      --stages <list>          subfinder,httpx,katana,dorking,dirsearch,grep_sensitive,export_txt
      --all                    run every stage (default)
      --force                  re-run completed stages

TUNING
      --threads <n>            concurrency (default 40)
      --timeout <sec>          per-tool timeout (default 900)
      --http-timeout <sec>     per-request timeout (default 10)
      --delay <ms>             delay between sensitive requests (default 200)
      --with-curl              append curl commands to TXT exports
      --katana-depth <n>       crawl depth (default 2)
      --dirs-limit <n>         max hosts to brute force (default 3)
      --dirs-threads <n>       dirsearch threads (default 20)
      --dirs-host <url>        specific dirsearch host(s)
      --url-scope <root|subs>  root = apex/www, subs = apex + subdomains (default root)
      --exclude <regex>        exclude hosts by regex
      --max-urls <n>           URLs embedded in report
      --no-report              skip HTML report

OUTPUT
      --json                   machine-readable summary on stdout
  -q, --quiet                  reduce console output
      --debug                  verbose logging

UTILITIES
      --doctor, --list-tools   toolchain status + install hints
      --init-config            create ./reconfox.config.json
  -h, --help
  -v, --version
```

Stage aliases are accepted for compatibility: `subs -> subfinder`, `probe -> httpx`, `crawl -> katana`, `dork -> dorking`, `dirs -> dirsearch`.

Exit code is `0` on success and `2` if one or more stages failed (a report is still produced). `Ctrl+C` triggers a partial export before exit.

---

## Output

Every run gets an isolated workspace:

```
output\
  example.com\
    20260101-120000\
      meta.json                 run metadata, options, tool status
      state.json                per-stage state (resumable)
      summary.json              machine-readable stats
      report.html               self-contained HTML report (logo embedded)
      logo.png                  copied transparent brand mark
      subdomains.txt            merged unique subdomains
      subdomains.json           subdomains with status fields
      targets.txt               subdomains + apex, used for probing
      live.json                 structured httpx output
      live.txt                  live URLs with [status] prefix
      crawl-seeds.txt           in-scope URLs handed to katana
      crawled.json              harvested URLs with status_code / redirect_url
      crawled.txt               harvested URLs with [status] prefix
      crawl-sources.json        source counts, known hosts, external / out-of-scope / not-known drops
      all-urls.txt              combined in-scope URL set
      dork-queries.json         generated dork queries + search links
      dork-queries.txt          manual dork queries + search links
      dork.json                 scope-filtered dork URLs with status, true/FP/FN score and verdict
      dork-urls.txt             dork result URLs
      dirs.json                 dirsearch findings grouped by host
      dirs-flat.json            flat finding list
      crtsh.json                crt.sh fallback hostnames, when used
      sensitive_findings.json   {url, status_code, category, match, true_score, false_score, false_positive_score, false_negative_score, verdict, evidence, source, manual_test}
      sensitive_findings.txt    [status] [true X% / FP Y% / FN Z%] [verdict] [category] [source/evidence] url -> match
      vuln_candidates.json      vulnerability candidates grouped by category with URL, status_code and scores
      vuln_candidates.txt       per-vulnerability candidate URLs with [status] and true/FP/FN scores
      exports.json              timestamped export manifest
      logs/run.log              live console log captured by the web app
      raw/
        subfinder.txt  assetfinder.txt  crtsh.txt
        httpx.json  httpx.jsonl
        katana.txt  gau.txt  sitemap.txt  native.txt
        dirs/<host>.json
```

Timestamped TXT exports are written to `output/`:

```
subdomains_<timestamp>.txt
probed_urls_<timestamp>.txt
crawled_urls_<timestamp>.txt
sensitive_findings_<timestamp>.txt
vuln_candidates_<timestamp>.txt
dork_queries_<timestamp>.txt
dork_urls_<timestamp>.txt
```

Each URL line starts with `[status]` and, for sensitive/dork findings, `[true X% / FP Y% / FN Z%] [verdict]`; redirects are shown as `[status] target -> redirect`. With `--with-curl`, a `Test: curl ...` line follows each finding. Findings also include a ready-to-copy manual curl command in the HTML report. The same files are copied into the workspace `exports/` folder.

The HTML report has tabs for Overview, Subdomains, Probed URLs, Crawled URLs, Sensitive Findings, Vuln Candidates, Dorking, Directories and Methodology, with search/filter, status badges and links to output files. Dork query links open Google, Bing, DuckDuckGo and Brave.

---

## Configuration

Defaults live in `src/config/config.js`. Create a project-local override:

```powershell
node .\reconfox.js --init-config
```

`reconfox.config.json` is deep-merged over the defaults, so you only need the keys you change. Common tweaks:

```json
{
  "outputDir": "output",
  "defaults": {
    "threads": 80,
    "delay": 200,
    "withCurl": true,
    "dirsLimit": 5,
    "harvestTimeout": 300,
    "crawlMaxUrls": 20000,
    "crawlKnownHostsOnly": false,
    "sitemapHarvest": true,
    "sitemapMaxHosts": 10,
    "sitemapMaxFiles": 20,
    "nativeCrawl": true,
    "nativeCrawlMaxPages": 10,
    "dorkSearch": true,
    "dorkMaxQueries": 23,
    "dorkResultsPerQuery": 10,
    "dorkMaxUrls": 250,
    "dorkConcurrency": 2,
    "dorkDelay": 900,
    "dorkTimeout": 15,
    "dorkEngines": ["duckduckgo", "bing"],
    "grepMaxUrls": 5000,
    "grepConcurrency": 5,
    "grepTimeout": 5,
    "grepMinConfidence": 45,
    "grepSensitiveProbe": true,
    "grepSensitiveProbeHosts": 3
  },
  "tools": {
    "dirsearch": { "cmd": ["python", "-m", "dirsearch"] }
  }
}
```

- Any tool command can be an argv array, e.g. a full path or `["python", "-m", "dirsearch"]`.
- `RECONFOX_CONFIG=/path/to/config.json` selects an explicit config file.
- Media and archive extensions (images, fonts, video, zip, exe, ...) are excluded from crawl/dork/probe and sensitive grep, except backup-like archives (`backup.zip`, `www.tar.gz`, `db.sql.gz`, ...) which are kept for path-level detection.
- `--url-scope root` keeps crawl/dork/grep on the apex and `www` host; `--url-scope subs` includes every subdomain.
- By default crawl results are not limited to previously known hosts: every in-scope internal subdomain is allowed, while URLs on external domains are filtered by `urlScope` and counted in `crawl-sources.json` under `externalDropped`.
- `crawlKnownHostsOnly` is an opt-in hardening switch. When set to `true`, katana, gau/waybackurls, robots/sitemap harvesting and native HTML crawling are restricted to hosts already discovered in `subdomains.json`, `live.json`, `live.txt`, `targets.txt` or the apex domain.
- `sitemapHarvest` enables built-in `robots.txt` + `sitemap.xml` discovery (default `true`). `sitemapMaxHosts` limits origins and `sitemapMaxFiles` limits sitemap files, including sitemap indexes.
- `--dirs-host` overrides are still scope-checked; external hosts are ignored before dirsearch runs.
- `nativeCrawl` enables the built-in HTML link fallback when `katana` is missing or yields no in-scope URLs (default `true`). `nativeCrawlMaxPages` caps fetched pages.
- `dorkSearch` controls the dorking stage; `dorkMaxQueries`, `dorkResultsPerQuery` and `dorkMaxUrls` bound the search volume. `dorkMaxQueries` defaults to 23 so every built-in category is covered. `dorkEngines` defaults to DuckDuckGo first with Bing fallback. Direct DDG may return HTTP 403 in some regions, so the DDG engine uses the Jina reader endpoint (`r.jina.ai`) to fetch DuckDuckGo HTML when direct access is blocked.
- Dork results carry `status_code`, `true_score`, `false_score`, `false_positive_score`, `false_negative_score`, `verdict`, `category`, `query` and `engine`. Status 200/2xx raises confidence; 404/410 strongly lowers it.
- `grepConcurrency` controls parallel sensitive requests; `grepTimeout` caps each request at 5 seconds by default.
- `grepMinConfidence` drops low-signal indicators (default 45). Each finding carries `true_score`, `false_score`, `false_positive_score`, `false_negative_score`, `verdict` (`likely-true`, `needs-review`, `weak`, `likely-false`), `evidence` (`path`/`query`/`body`) and `source` (`crawl`, `dork`, `dirsearch`, `probe`, `live`), plus a `manual_test` curl command.
- Query/value heuristics cover `Auth`, `IDOR`, `SQLi`, `LFI`, `SSRF`, `SSTI`, `Open Redirect`, `XSS`, `Command Injection` and `CSRF`; response bodies also flag suspicious external `href`/`src`/`action` links as `Broken Link Hijacking`.
- `vuln_candidates.json`/`.txt` group candidates by vulnerability class (`Open Redirect`, `XSS`, `SQLi`, `LFI`, `SSRF`, `SSTI`, `Command Injection`, `CSRF`, `Broken Link Hijacking`, `IDOR`). Every candidate includes the exact URL, HTTP status code, matched parameter/path, verdict and true/FP/FN scores. The HTML report adds a dedicated **Vuln Candidates** tab.
- `grepSensitiveProbe` adds a curated high-signal path list (`.env`, `.git/config`, backup archives, SQL dumps, logs, config backups, Docker/npm lockfiles, actuator/Swagger/GraphQL endpoints) for the first live hosts. `grepSensitiveProbeHosts` bounds it to 3 hosts by default.
- Soft-404 responses are filtered by comparing each URL with a random-path baseline; empty-body responses are not treated as soft-404 matches.
- `--max-urls` bounds the URLs embedded in the HTML report and written to the main URL exports. `summary.json` is written after every stage, even with `--no-report`.
- Built-in HTTP reads stop at 512 KB per response by default, so large archives or streaming endpoints cannot stall a scan.
- If `httpx` is missing or fails to produce records, the HTTP probing stage falls back to the built-in Node HTTP client, and dork results are still status-probed.
- All tool invocations are visible in the console; add `--debug` for retries and details.

---

## Methodology mapping

1. **Scope & setup** - confirm the domain, pick stages, set concurrency/timeouts (`meta.json` records the exact command and tool availability).
2. **Passive enumeration** - `subfinder` (certificate transparency, passive sources) + `assetfinder`; merge/dedupe/normalise, keep only the target apex and its `*.target` subdomains, then apply `--exclude`. If both tools are missing or return no hosts, a built-in `crt.sh` certificate-transparency query is used as a fallback.
3. **HTTP probing** - `httpx` resolves live services and fingerprints status, title, technologies, CNAME, CDN and server. When `httpx` is unavailable, a built-in Node HTTP fallback still probes HTTPS/HTTP and records status and redirects.
4. **URL harvesting** - `katana` actively crawls live hosts while `gau` and `waybackurls` add historical URLs. The built-in robots/sitemap reader follows `Sitemap:` directives and sitemap indexes, and a native HTML link fallback extracts `href`/`src`/`action` URLs when `katana` is unavailable or yields nothing in scope. Every in-scope internal host is allowed by default; external domains are filtered and counted. Optional `crawlKnownHostsOnly` can further restrict crawling to previously discovered hosts. Everything is deduplicated, then enriched with HTTP status via the same probe logic as `httpx`.
5. **Dorking** - built-in search-engine queries target sensitive files, logs, secrets, config, backups, auth endpoints, open redirects, XSS, SQLi, command injection, CSRF and broken-link signals. Results are scope-filtered to the target, deduplicated, probed for status/redirect, and scored with true, false-positive and false-negative estimates.
6. **Content discovery** - `dirsearch` brute forces selected live hosts for paths, backups and config files.
7. **Sensitive grep** - a built-in HTTP client scans in-scope live, crawled, dorked and dirsearch URLs. Query/value heuristics cover `Auth`, `IDOR`, `SQLi`, `LFI`, `SSRF`, `SSTI`, `Open Redirect`, `XSS`, `Command Injection` and `CSRF`; paths use high-signal file/log/backup/config rules (`.env`, `.git/config`, `*.bak`, `*.sql`, `*.log`, backup archives, config backups, Docker/npm lockfiles, actuator/Swagger/GraphQL endpoints), and response bodies are checked for real secrets/keys, SQL dumps, log lines, config assignments, stack traces and suspicious external links. A curated probe list checks high-signal sensitive paths on the first live hosts. Media types and non-backup archives are skipped; soft-404 pages and 404/410 findings are discarded. Each remaining finding includes true/FP/FN scores, a verdict, evidence/source metadata and a manual curl verification command. Vulnerability candidates are additionally grouped by class with their URL and status code in `vuln_candidates.json/.txt` and the report's **Vuln Candidates** tab.
8. **Export & reporting** - status-aware TXT files, dork query/result exports, optional curl tests, and a branded HTML dashboard.

Findings are **indicators**, not confirmed vulnerabilities. Verify manually.

---

## Troubleshooting

| Problem | Fix |
| --- | --- |
| `node` not recognised | Reopen terminal after install, or install Node LTS |
| Go tool "not found" | Add `%USERPROFILE%\go\bin` to PATH, reopen terminal |
| `dirsearch` not found | `pip install dirsearch`, or set `tools.dirsearch.cmd` to `["python","-m","dirsearch"]` |
| PowerShell blocks script | `powershell -ExecutionPolicy Bypass -File .\install.ps1` |
| Stage skipped | Missing binary - run `--doctor`; other stages still run |
| No subdomains | Passive sources may be rate-limited or the domain has few records - probe still runs on the apex |
| Export folder missing | The configured `outputDir` (`./output` by default) is created automatically |
| No sensitive findings | Most paths are media/archive, soft-404, 404/410, or rate-limited; re-run with `--delay 0` and `--debug` |
| No dork results | Search engines may rate-limit, hide results or return 403 (DDG/Jina); lower `dorkConcurrency`, raise `dorkDelay`, or retry later |

---

## Legal

ReconnFox333 is for **authorised security testing only**. Only assess assets you own or have written permission to test. The authors accept no liability for misuse. Respect program scope, rate limits and applicable law.
