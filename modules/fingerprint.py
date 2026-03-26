import requests
import re
import json
import os
from datetime import datetime, timezone
requests.packages.urllib3.disable_warnings()

DB_PATH     = "technologies.json"
DB_MAX_DAYS = 7  # Auto-update if older than this

SECURITY_HEADERS = {
    "Strict-Transport-Security": {
        "severity": "HIGH",
        "detail": "Missing HSTS — site may be vulnerable to SSL stripping attacks"
    },
    "Content-Security-Policy": {
        "severity": "MEDIUM",
        "detail": "Missing CSP — increases risk of XSS attacks"
    },
    "X-Frame-Options": {
        "severity": "MEDIUM",
        "detail": "Missing X-Frame-Options — site may be vulnerable to clickjacking"
    },
    "X-Content-Type-Options": {
        "severity": "LOW",
        "detail": "Missing X-Content-Type-Options — MIME sniffing attacks possible"
    },
    "Referrer-Policy": {
        "severity": "LOW",
        "detail": "Missing Referrer-Policy — sensitive URLs may leak to third parties"
    },
    "Permissions-Policy": {
        "severity": "LOW",
        "detail": "Missing Permissions-Policy — browser features not restricted"
    },
}

WAF_SIGNATURES = {
    "Cloudflare":        [r"cf-ray", r"cloudflare", r"__cfduid"],
    "AWS WAF":           [r"awswaf", r"x-amzn-requestid"],
    "Akamai":            [r"akamai", r"x-akamai-transformed"],
    "Imperva/Incapsula": [r"incap_ses", r"visid_incap", r"x-iinfo"],
    "F5 BIG-IP":         [r"BigIP", r"F5", r"x-wa-info"],
    "Sucuri":            [r"x-sucuri-id", r"sucuri"],
    "Barracuda":         [r"barra_counter_session", r"barracuda"],
    "ModSecurity":       [r"mod_security", r"NOYB"],
}

def load_db():
    """Load Wappalyzer database, auto-updating if stale."""
    should_update = False

    if not os.path.exists(DB_PATH):
        should_update = True
    else:
        age_days = (
            datetime.now(timezone.utc).timestamp() -
            os.path.getmtime(DB_PATH)
        ) / 86400
        if age_days > DB_MAX_DAYS:
            print(f"  [Fingerprint] Database is {age_days:.0f} days old — updating...")
            should_update = True

    if should_update:
        print("  [Fingerprint] Downloading latest Wappalyzer fingerprints...")
        base     = "https://raw.githubusercontent.com/enthec/webappanalyzer/main/src/technologies"
        combined = {}
        for char in "abcdefghijklmnopqrstuvwxyz_":
            try:
                r = requests.get(f"{base}/{char}.json", timeout=10)
                if r.status_code == 200:
                    combined.update(r.json())
            except Exception:
                pass
        with open(DB_PATH, "w") as f:
            json.dump(combined, f)
        print(f"  [Fingerprint] Updated — {len(combined)} technologies loaded")

    with open(DB_PATH) as f:
        return json.load(f)

def match_pattern(pattern_str, target):
    """
    Wappalyzer patterns can include version capture groups after \\;
    e.g. "jQuery v([\d.]+)\\;version:\\1"
    We strip the metadata and just match the regex.
    """
    pattern = pattern_str.split("\\;")[0]
    try:
        return bool(re.search(pattern, target, re.IGNORECASE))
    except re.error:
        return False

def detect_technologies(headers, body, cookies):
    """
    Match response against Wappalyzer fingerprint database.
    Checks headers, HTML body, cookies, and meta tags.
    """
    db       = load_db()
    detected = {}
    
    headers_str = json.dumps(dict(headers))
    body_str    = body or ""
    cookies_str = json.dumps(cookies)

    for tech_name, tech_data in db.items():
        matched = False

        # Check headers
        for header_name, pattern in tech_data.get("headers", {}).items():
            for key, value in headers.items():
                if key.lower() == header_name.lower():
                    if match_pattern(pattern, value):
                        matched = True
                        break

        # Check HTML body
        if not matched:
            for pattern in tech_data.get("html", []) if isinstance(tech_data.get("html"), list) else [tech_data.get("html", "")]:
                if pattern and match_pattern(pattern, body_str):
                    matched = True
                    break

        # Check cookies
        if not matched:
            for cookie_name, pattern in tech_data.get("cookies", {}).items():
                if match_pattern(cookie_name, cookies_str):
                    matched = True
                    break

        # Check script src attributes
        if not matched:
            scripts = re.findall(r'<script[^>]+src=["\']([^"\']+)["\']', body_str, re.IGNORECASE)
            for pattern in tech_data.get("scriptSrc", []) if isinstance(tech_data.get("scriptSrc"), list) else [tech_data.get("scriptSrc", "")]:
                if pattern:
                    for script in scripts:
                        if match_pattern(pattern, script):
                            matched = True
                            break

        if matched:
            detected[tech_name] = {
                "name":       tech_name,
                "categories": tech_data.get("cats", []),
                "website":    tech_data.get("website", ""),
            }

    return detected

def detect_waf(headers, body):
    headers_str = str(headers).lower()
    body_str    = (body or "").lower()
    combined    = headers_str + body_str
    for waf, patterns in WAF_SIGNATURES.items():
        for pattern in patterns:
            if re.search(pattern.lower(), combined):
                return waf
    return None

def analyze_security_headers(headers):
    findings = []
    present  = []
    missing  = []
    for header, meta in SECURITY_HEADERS.items():
        if header.lower() in {k.lower() for k in headers.keys()}:
            present.append(header)
        else:
            missing.append(header)
            findings.append({
                "type":     f"MISSING_{header.upper().replace('-', '_')}",
                "severity": meta["severity"],
                "detail":   meta["detail"]
            })
    return present, missing, findings

def check_information_disclosure(headers):
    findings        = []
    disclosure_hdrs = ["Server", "X-Powered-By", "X-AspNet-Version",
                       "X-Generator", "X-Drupal-Cache"]
    for header in disclosure_hdrs:
        for key, value in headers.items():
            if key.lower() == header.lower():
                findings.append({
                    "type":     "INFORMATION_DISCLOSURE",
                    "severity": "LOW",
                    "detail":   f"{key}: {value} — server version exposed"
                })
    return findings

def fetch(url):
    try:
        r = requests.get(
            url, timeout=10, verify=False, allow_redirects=True,
            headers={"User-Agent": "Mozilla/5.0 (compatible; recon-toolkit/1.0)"}
        )
        return r
    except Exception:
        return None

def run(domain):
    print(f"  [Fingerprint] Analyzing {domain}...")

    url  = f"https://{domain}"
    resp = fetch(url)
    if not resp:
        url  = f"http://{domain}"
        resp = fetch(url)
    if not resp:
        return {"domain": domain, "error": "Could not reach target", "findings": []}

    headers   = dict(resp.headers)
    body      = resp.text
    cookies   = {c.name: c.value for c in resp.cookies}

    technologies = detect_technologies(headers, body, cookies)
    waf          = detect_waf(headers, body)
    present_hdrs, missing_hdrs, header_findings = analyze_security_headers(headers)
    disclosure_findings = check_information_disclosure(headers)

    all_findings = header_findings + disclosure_findings
    if waf:
        all_findings.insert(0, {
            "type":     "WAF_DETECTED",
            "severity": "INFO",
            "detail":   f"{waf} WAF detected — active scanning may be blocked"
        })

    print(f"  [Fingerprint] Technologies detected: {len(technologies)}")
    print(f"  [Fingerprint] WAF: {waf if waf else 'None detected'}")
    print(f"  [Fingerprint] Security header findings: {len(header_findings)}")

    return {
        "domain":           domain,
        "final_url":        resp.url,
        "status_code":      resp.status_code,
        "technologies":     technologies,
        "waf":              waf,
        "headers":          headers,
        "security_headers": {"present": present_hdrs, "missing": missing_hdrs},
        "findings":         all_findings,
    }