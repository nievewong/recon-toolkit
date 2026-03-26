# Recon Toolkit

An automated reconnaissance framework for penetration testing engagements. Given a target domain, it runs a full passive and active recon pipeline across 8 modules, aggregates findings by severity, and produces a professional HTML report with screenshots — ready to inform your Burp Suite testing scope.

Built to complement manual testing tools like Burp Suite Pro by automating the reconnaissance phase that precedes active testing: DNS enumeration, subdomain discovery, tech stack fingerprinting, port scanning, CVE lookup, OSINT gathering, and visual attack surface mapping via screenshots.

## Architecture

```
Target Domain
      ↓
┌─────────────────────────────────────────────────────┐
│  DNS Enumeration — records, zone transfer, SPF/DMARC │
└─────────────────────────────────────────────────────┘
      ↓
┌─────────────────────────────────────────────────────┐
│  Subdomain Enumeration — crt.sh + wordlist bruteforce│
└─────────────────────────────────────────────────────┘
      ↓
┌─────────────────────────────────────────────────────┐
│  Fingerprinting — 7,500+ Wappalyzer signatures,     │
│  WAF detection, security header analysis             │
└─────────────────────────────────────────────────────┘
      ↓
┌──────────────────────────┬──────────────────────────┐
│  Shodan — indexed ports, │  Port Scanner — direct   │
│  services, CVEs          │  TCP scan, banner grab   │
└──────────────────────────┴──────────────────────────┘
      ↓
┌─────────────────────────────────────────────────────┐
│  CVE Lookup — NVD API, CVSS-rated findings for      │
│  detected technology versions                        │
└─────────────────────────────────────────────────────┘
      ↓
┌─────────────────────────────────────────────────────┐
│  OSINT — WHOIS, email harvesting, breach exposure,  │
│  robots.txt, security.txt, sitemap                  │
└─────────────────────────────────────────────────────┘
      ↓
┌─────────────────────────────────────────────────────┐
│  Screenshots — headless Chromium captures of main   │
│  domain and interesting subdomains                   │
└─────────────────────────────────────────────────────┘
      ↓
HTML report + JSON output
```

## Modules

| Module | What it does |
|---|---|
| `dns` | A/AAAA/MX/NS/TXT/SOA/CNAME records, zone transfer attempts, SPF/DMARC checks |
| `subdomain` | Certificate transparency logs (crt.sh with retry) + wordlist bruteforce, active verification |
| `fingerprint` | 7,515 technology signatures via Wappalyzer database (auto-updates every 7 days), WAF detection, 6 security header checks |
| `shodan` | Open ports, running services, CVEs from Shodan's indexed data |
| `portscan` | Direct TCP port scan across 32 common ports with banner grabbing (including SSL/HTTPS) |
| `cve` | NVD CVE lookup for detected technologies, CVSS-rated findings for scores ≥7.0 |
| `osint` | WHOIS, email harvesting from crt.sh and common pages, breach exposure via HIBP, robots.txt, security.txt |
| `screenshot` | Headless Chromium screenshots of main domain and interesting subdomains via Playwright |

## Report Output

Generates a professional HTML report with:
- Summary cards (High / Medium / Low / Info finding counts)
- All findings table sorted by severity with module attribution
- Target overview (WHOIS, WAF, registrar, subdomain count)
- Technologies detected
- Security headers (present/missing)
- Interesting subdomains
- DNS records
- OSINT (breach exposure, emails, robots.txt disallowed paths)
- Shodan exposed services
- Port scan results with service banners
- CVE lookup table with CVSS scores and NVD links
- Screenshot gallery

Also saves raw results as JSON when `--json` flag is used.

## Setup

```bash
git clone <repo>
cd recon-toolkit
python3 -m venv venv
source venv/bin/activate
pip install requests python-dotenv dnspython shodan beautifulsoup4 whois playwright flask
playwright install chromium
```

Create a `.env` file:
```
SHODAN_API_KEY=your_key
HIBP_API_KEY=your_key  # optional — free tier works without it
```

## Usage

```bash
# Full recon
python3 main.py apple.com

# Skip slow subdomain enumeration
python3 main.py apple.com --skip subdomain

# Run specific modules only
python3 main.py apple.com --modules dns,fingerprint,portscan

# Save JSON output alongside HTML report
python3 main.py apple.com --json

# Skip HTML report (JSON only)
python3 main.py apple.com --json --no-report

# See all options
python3 main.py --help
```

## CLI Reference

```
usage: main.py [-h] [--modules MODULES] [--skip SKIP] [--json] [--no-report] domain

options:
  --modules, -m   Comma-separated modules to run (default: all)
                  Options: dns, subdomain, fingerprint, shodan, portscan, cve, osint, screenshot
  --skip,    -s   Comma-separated modules to skip
  --json,    -j   Save raw results as JSON
  --no-report     Skip HTML report generation
```

## Sample Output

```
============================================================
  RECON TOOLKIT — 127.0.0.1
  Modules: dns, fingerprint, portscan, cve, osint, screenshot
============================================================

=== DNS ENUMERATION ===
  [DNS] Enumerating records for 127.0.0.1...
  [DNS] Found 0 IPs, 0 nameservers, 2 findings

=== FINGERPRINTING ===
  [Fingerprint] Analyzing 127.0.0.1...
  [Fingerprint] Technologies detected: 2
  [Fingerprint] WAF: None detected
  [Fingerprint] Security header findings: 6

=== PORT SCAN ===
  [PortScan] Starting port scan for 127.0.0.1...
  [PortScan] Scanning 127.0.0.1 (32 ports)...
  [PortScan] 127.0.0.1 — 3 open ports: [22, 80, 5900]
  [PortScan] High risk ports found: 1

=== CVE LOOKUP ===
  [CVE] Looking up CVEs for 2 detected technologies...
  [CVE] Searching: Apache HTTP Server...
  [CVE] Searching: Debian...
  [CVE] Technologies with CVEs: 2
  [CVE] High/Critical CVEs: 5

=== OSINT ===
  [OSINT] Starting OSINT gathering for 127.0.0.1...
  [OSINT] Running WHOIS lookup...
  [OSINT] Harvesting emails from certificate logs...
  [OSINT] Checking common pages for exposed emails...
  [OSINT] Checking for security.txt...
  [OSINT] Checking breach exposure...
  [OSINT] Checking robots.txt and sitemap...
  [OSINT] Emails found: 0
  [OSINT] Breach exposure: 0 breaches
  [OSINT] Findings: 0

=== SCREENSHOTS ===
  [Screenshot] Starting screenshot capture for 127.0.0.1...
  [Screenshot] Capturing 1 targets (max 20)...
  [Screenshot] (1/1) http://127.0.0.1...
  [Screenshot] Done — 1 captured, 0 failed

============================================================
  SCAN COMPLETE — 17 total findings
============================================================
  [JSON] Saved to reports/output/127.0.0.1_20260326_130640.json

  [Report] Saved to reports/output/127.0.0.1_20260326_130640.html

```
## Sample Report

![Sample reconnaissance report showing findings table](docs/sample-report.png)

## Notes

- The Wappalyzer fingerprint database (`technologies.json`) auto-downloads on first run and refreshes every 7 days
- Port scanning uses 50 concurrent threads for speed — reduce `max_workers` in `port_scanner.py` if needed
- Screenshot capture defaults to 20 targets max — main domain first, then interesting subdomains
- NVD CVE API is rate-limited to 5 requests/30 seconds without an API key — the module handles this automatically
- crt.sh can be unreliable under load — subdomain module retries 3 times before falling back to bruteforce only

## Roadmap
- [ ] Progress bar for long-running operations
- [ ] Burp Suite API integration — pull scan results directly into the report
- [ ] MITRE ATT&CK mapping for discovered CVEs
- [ ] Additional wordlist support for subdomain bruteforce
- [ ] Email validation — identify employee email format patterns