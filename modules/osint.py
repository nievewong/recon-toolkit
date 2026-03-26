import requests
import re
import whois
import os
from dotenv import load_dotenv

load_dotenv()

def get_whois(domain):
    """Pull WHOIS registration data for the domain."""
    print(f"  [OSINT] Running WHOIS lookup...")
    try:
        w = whois.whois(domain)
        return {
            "registrar":    w.registrar,
            "creation_date": str(w.creation_date[0]) if isinstance(w.creation_date, list) else str(w.creation_date),
            "expiry_date":  str(w.expiration_date[0]) if isinstance(w.expiration_date, list) else str(w.expiration_date),
            "updated_date": str(w.updated_date[0]) if isinstance(w.updated_date, list) else str(w.updated_date),
            "name_servers": w.name_servers if isinstance(w.name_servers, list) else [w.name_servers],
            "org":          w.org,
            "country":      w.country,
            "emails":       w.emails if isinstance(w.emails, list) else [w.emails] if w.emails else [],
        }
    except Exception as e:
        return {"error": str(e)}

def harvest_emails_from_crt(domain):
    """
    Extract email addresses from certificate transparency logs.
    Certs sometimes contain contact emails in the subject field.
    """
    print(f"  [OSINT] Harvesting emails from certificate logs...")
    emails = set()
    try:
        r = requests.get(
            f"https://crt.sh/?q={domain}&output=json",
            timeout=15,
            headers={"User-Agent": "recon-toolkit/1.0"}
        )
        if r.status_code == 200:
            text = r.text
            # Extract email pattern from cert data
            found = re.findall(
                r'[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}',
                text
            )
            for email in found:
                # Only include emails from the target domain
                if domain in email.lower():
                    emails.add(email.lower())
    except Exception as e:
        print(f"  [OSINT] Email harvest error: {e}")
    return list(emails)

def harvest_emails_from_headers(domain):
    """Check common pages for exposed email addresses."""
    print(f"  [OSINT] Checking common pages for exposed emails...")
    emails  = set()
    targets = [
        f"https://{domain}",
        f"https://{domain}/contact",
        f"https://{domain}/about",
        f"https://{domain}/team",
        f"https://{domain}/security.txt",
        f"https://{domain}/.well-known/security.txt",
    ]
    email_pattern = re.compile(
        r'[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}'
    )
    for url in targets:
        try:
            r = requests.get(
                url, timeout=8, verify=False,
                headers={"User-Agent": "Mozilla/5.0 (compatible; recon-toolkit/1.0)"},
                allow_redirects=True
            )
            found = email_pattern.findall(r.text)
            for email in found:
                if domain in email.lower():
                    emails.add(email.lower())
        except Exception:
            pass
    return list(emails)

def check_security_txt(domain):
    """
    Check for security.txt — a standard file where companies list
    their responsible disclosure / bug bounty contact info.
    Useful to know before a pentest engagement.
    """
    print(f"  [OSINT] Checking for security.txt...")
    urls = [
        f"https://{domain}/security.txt",
        f"https://{domain}/.well-known/security.txt",
    ]
    for url in urls:
        try:
            r = requests.get(
                url, timeout=8, verify=False,
                headers={"User-Agent": "Mozilla/5.0 (compatible; recon-toolkit/1.0)"}
            )
            if r.status_code == 200 and "contact" in r.text.lower():
                return {
                    "found": True,
                    "url":   url,
                    "content": r.text[:500]
                }
        except Exception:
            pass
    return {"found": False}

def check_breach_exposure(domain):
    """
    Check if the domain has appeared in known data breaches
    using the HIBP domain search (requires no API key for domain-level check).
    """
    print(f"  [OSINT] Checking breach exposure...")
    try:
        r = requests.get(
            f"https://haveibeenpwned.com/api/v3/breaches",
            timeout=10,
            headers={
                "User-Agent": "recon-toolkit/1.0",
                "hibp-api-key": os.getenv("HIBP_API_KEY", "")
            }
        )
        if r.status_code == 200:
            breaches = r.json()
            # Find breaches that include this domain
            domain_breaches = [
                {
                    "name":          b["Name"],
                    "date":          b["BreachDate"],
                    "pwn_count":     b["PwnCount"],
                    "data_classes":  b["DataClasses"],
                    "description":   b["Description"][:200]
                }
                for b in breaches
                if domain.lower().replace("www.", "") in b.get("Domain", "").lower()
            ]
            return {
                "breaches_found": len(domain_breaches),
                "breaches":       domain_breaches
            }
        elif r.status_code == 401:
            return {"error": "HIBP API key required for breach lookup — add HIBP_API_KEY to .env"}
    except Exception as e:
        return {"error": str(e)}
    return {"breaches_found": 0, "breaches": []}

def check_robots_and_sitemap(domain):
    """
    Check robots.txt and sitemap.xml — often reveal hidden paths
    and endpoints that aren't linked from the main site.
    """
    print(f"  [OSINT] Checking robots.txt and sitemap...")
    results = {}
    targets = {
        "robots":  f"https://{domain}/robots.txt",
        "sitemap": f"https://{domain}/sitemap.xml",
    }
    for name, url in targets.items():
        try:
            r = requests.get(
                url, timeout=8, verify=False,
                headers={"User-Agent": "Mozilla/5.0 (compatible; recon-toolkit/1.0)"}
            )
            if r.status_code == 200:
                results[name] = {
                    "found":   True,
                    "url":     url,
                    "content": r.text[:1000]
                }
                # Extract disallowed paths from robots.txt
                if name == "robots":
                    disallowed = re.findall(
                        r'Disallow:\s*(.+)', r.text
                    )
                    results[name]["disallowed_paths"] = list(dict.fromkeys([p.strip() for p in disallowed if p.strip()]))
            else:
                results[name] = {"found": False}
        except Exception:
            results[name] = {"found": False}
    return results

def run(domain):
    """Main entry point — runs full OSINT gathering."""
    print(f"  [OSINT] Starting OSINT gathering for {domain}...")

    whois_data   = get_whois(domain)
    crt_emails   = harvest_emails_from_crt(domain)
    page_emails  = harvest_emails_from_headers(domain)
    security_txt = check_security_txt(domain)
    breach_data  = check_breach_exposure(domain)
    robots_data  = check_robots_and_sitemap(domain)

    # Combine and deduplicate emails
    all_emails = list(set(crt_emails + page_emails))

    # Generate findings
    findings = []

    if breach_data.get("breaches_found", 0) > 0:
        findings.append({
            "type":     "BREACH_EXPOSURE",
            "severity": "HIGH",
            "detail":   f"Domain found in {breach_data['breaches_found']} known data breaches"
        })

    if all_emails:
        findings.append({
            "type":     "EMAIL_EXPOSURE",
            "severity": "INFO",
            "detail":   f"{len(all_emails)} email addresses harvested — potential phishing targets"
        })

    if robots_data.get("robots", {}).get("disallowed_paths"):
        paths = robots_data["robots"]["disallowed_paths"]
        findings.append({
            "type":     "ROBOTS_DISCLOSURE",
            "severity": "INFO",
            "detail":   f"robots.txt disallows {len(paths)} paths — may reveal hidden endpoints"
        })

    if security_txt.get("found"):
        findings.append({
            "type":     "SECURITY_TXT_FOUND",
            "severity": "INFO",
            "detail":   f"security.txt found at {security_txt['url']} — check for bug bounty scope"
        })

    print(f"  [OSINT] Emails found: {len(all_emails)}")
    print(f"  [OSINT] Breach exposure: {breach_data.get('breaches_found', 0)} breaches")
    print(f"  [OSINT] Findings: {len(findings)}")

    return {
        "domain":       domain,
        "whois":        whois_data,
        "emails":       all_emails,
        "security_txt": security_txt,
        "breaches":     breach_data,
        "robots":       robots_data,
        "findings":     findings,
    }
