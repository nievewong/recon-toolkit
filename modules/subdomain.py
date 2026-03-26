import requests
import dns.resolver
import dns.exception
import concurrent.futures
import time

# Common subdomain wordlist — covers the most frequent findings in real engagements
WORDLIST = [
    "www", "mail", "remote", "blog", "webmail", "server", "ns1", "ns2",
    "smtp", "secure", "vpn", "api", "dev", "staging", "test", "portal",
    "admin", "mx", "email", "cloud", "ftp", "ssh", "git", "gitlab",
    "jenkins", "jira", "confluence", "beta", "app", "mobile", "static",
    "cdn", "media", "images", "upload", "download", "backup", "db",
    "database", "mysql", "redis", "elastic", "kibana", "grafana", "monitor",
    "status", "health", "internal", "intranet", "corp", "office", "helpdesk",
    "support", "login", "auth", "sso", "oauth", "id", "accounts", "pay",
    "shop", "store", "checkout", "legacy", "old", "new", "v2", "v3"
]

def query_crt_sh(domain, retries=3, timeout=15):
    """
    Query certificate transparency logs via crt.sh.
    Retries on timeout since crt.sh can be unreliable under load.
    """
    print(f"  [Subdomain] Querying certificate transparency logs...")
    subdomains = set()

    for attempt in range(1, retries + 1):
        try:
            r = requests.get(
                f"https://crt.sh/?q=%.{domain}&output=json",
                timeout=timeout,
                headers={"User-Agent": "recon-toolkit/1.0"}
            )
            if r.status_code == 200:
                for entry in r.json():
                    name = entry.get("name_value", "")
                    for sub in name.splitlines():
                        sub = sub.strip().lower()
                        if sub.endswith(f".{domain}") and "*" not in sub:
                            subdomains.add(sub)
                print(f"  [Subdomain] crt.sh found {len(subdomains)} subdomains")
                return subdomains
            else:
                print(f"  [Subdomain] crt.sh attempt {attempt}/{retries} — HTTP {r.status_code}")
        except requests.exceptions.Timeout:
            print(f"  [Subdomain] crt.sh attempt {attempt}/{retries} timed out — {'retrying...' if attempt < retries else 'giving up'}")
        except Exception as e:
            print(f"  [Subdomain] crt.sh attempt {attempt}/{retries} error: {e}")

    print(f"  [Subdomain] crt.sh unavailable — falling back to bruteforce only")
    return subdomains

def resolve_subdomain(subdomain):
    """Check if a subdomain resolves to an IP — if it does, it exists."""
    try:
        answers = dns.resolver.resolve(subdomain, "A", lifetime=3)
        ips = [str(r) for r in answers]
        return {"subdomain": subdomain, "ips": ips, "status": "ACTIVE"}
    except Exception:
        return None

def bruteforce(domain):
    """
    Try each word in the wordlist as a subdomain and check if it resolves.
    Uses a thread pool to check many subdomains simultaneously.
    """
    print(f"  [Subdomain] Bruteforcing {len(WORDLIST)} common subdomains...")
    candidates = [f"{word}.{domain}" for word in WORDLIST]
    found = []

    with concurrent.futures.ThreadPoolExecutor(max_workers=20) as executor:
        futures = {executor.submit(resolve_subdomain, sub): sub for sub in candidates}
        for future in concurrent.futures.as_completed(futures):
            result = future.result()
            if result:
                found.append(result)

    print(f"  [Subdomain] Bruteforce found {len(found)} active subdomains")
    return found

def verify_active(subdomains_from_crt, domain):
    """
    Verify which crt.sh subdomains are currently active by resolving them.
    crt.sh shows historical certs — some subdomains may no longer exist.
    """
    print(f"  [Subdomain] Verifying {len(subdomains_from_crt)} crt.sh subdomains...")
    active = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=20) as executor:
        futures = {
            executor.submit(resolve_subdomain, sub): sub
            for sub in subdomains_from_crt
        }
        for future in concurrent.futures.as_completed(futures):
            result = future.result()
            if result:
                active.append(result)
    return active

def check_interesting(subdomain):
    """Flag subdomains that are likely to be high value targets."""
    interesting_keywords = [
        "admin", "dev", "staging", "test", "internal", "vpn", "api",
        "backup", "db", "database", "jenkins", "gitlab", "jira",
        "confluence", "kibana", "grafana", "elastic", "legacy", "old"
    ]
    name = subdomain.lower()
    return any(kw in name for kw in interesting_keywords)

def run(domain):
    """Main entry point — runs full subdomain enumeration."""
    print(f"  [Subdomain] Starting enumeration for {domain}...")

    # Method 1 — certificate transparency
    crt_subdomains = query_crt_sh(domain)

    # Method 2 — bruteforce common names
    bruteforce_results = bruteforce(domain)
    bruteforce_names = {r["subdomain"] for r in bruteforce_results}

    # Verify crt.sh results are currently active
    active_crt = verify_active(crt_subdomains, domain)

    # Combine and deduplicate
    all_active = {r["subdomain"]: r for r in bruteforce_results}
    for r in active_crt:
        all_active[r["subdomain"]] = r

    # Flag interesting subdomains
    findings = []
    for sub, data in all_active.items():
        if check_interesting(sub):
            findings.append({
                "type":     "INTERESTING_SUBDOMAIN",
                "severity": "INFO",
                "detail":   f"{sub} ({', '.join(data['ips'])}) — may expose sensitive functionality"
            })

    active_list = list(all_active.values())
    active_list.sort(key=lambda x: x["subdomain"])

    print(f"  [Subdomain] Total active subdomains found: {len(active_list)}")
    print(f"  [Subdomain] Interesting subdomains: {len(findings)}")

    return {
        "domain":              domain,
        "total_found":         len(active_list),
        "subdomains":          active_list,
        "interesting_count":   len(findings),
        "findings":            findings,
    }