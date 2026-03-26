import shodan
import os
from dotenv import load_dotenv

load_dotenv()
API_KEY = os.getenv("SHODAN_API_KEY")

# Ports commonly associated with sensitive or dangerous services
SENSITIVE_PORTS = {
    21:    "FTP — often unencrypted, check for anonymous access",
    22:    "SSH — check for weak credentials or outdated version",
    23:    "Telnet — unencrypted, should not be exposed",
    25:    "SMTP — check for open relay",
    80:    "HTTP — check for unencrypted services",
    443:   "HTTPS",
    445:   "SMB — high risk if exposed to internet (EternalBlue etc.)",
    1433:  "MSSQL — database exposed to internet",
    1521:  "Oracle DB — database exposed to internet",
    3306:  "MySQL — database exposed to internet",
    3389:  "RDP — high risk if exposed, check for BlueKeep",
    4444:  "Common Metasploit/backdoor port",
    5432:  "PostgreSQL — database exposed to internet",
    5900:  "VNC — remote desktop, often weakly authenticated",
    6379:  "Redis — often unauthenticated by default",
    8080:  "HTTP alternate — often dev/staging servers",
    8443:  "HTTPS alternate",
    9200:  "Elasticsearch — often unauthenticated by default",
    27017: "MongoDB — often unauthenticated by default",
}

HIGH_RISK_PORTS = [23, 445, 3389, 4444, 6379, 9200, 27017, 1433, 3306, 5432]

def lookup_ip(api, ip):
    """Look up a single IP in Shodan."""
    try:
        data = api.host(ip)
        ports    = data.get("ports", [])
        vulns    = list(data.get("vulns", {}).keys())
        hostnames = data.get("hostnames", [])

        services = []
        for item in data.get("data", []):
            services.append({
                "port":      item.get("port"),
                "transport": item.get("transport", "tcp"),
                "product":   item.get("product", "N/A"),
                "version":   item.get("version", ""),
                "banner":    item.get("data", "")[:150].strip(),
            })

        # Generate findings
        findings = []

        # Flag CVEs
        for cve in vulns:
            findings.append({
                "type":     "CVE",
                "severity": "HIGH",
                "detail":   f"{cve} found on {ip}"
            })

        # Flag high risk ports
        for port in ports:
            if port in HIGH_RISK_PORTS:
                note = SENSITIVE_PORTS.get(port, "")
                findings.append({
                    "type":     "HIGH_RISK_PORT",
                    "severity": "HIGH",
                    "detail":   f"Port {port} open on {ip} — {note}"
                })
            elif port in SENSITIVE_PORTS:
                findings.append({
                    "type":     "SENSITIVE_PORT",
                    "severity": "MEDIUM",
                    "detail":   f"Port {port} open on {ip} — {SENSITIVE_PORTS[port]}"
                })

        return {
            "ip":          ip,
            "org":         data.get("org", "N/A"),
            "country":     data.get("country_name", "N/A"),
            "hostnames":   hostnames,
            "ports":       ports,
            "services":    services,
            "vulns":       vulns,
            "last_seen":   data.get("last_update", "N/A"),
            "findings":    findings,
        }

    except shodan.APIError as e:
        return {
            "ip":       ip,
            "error":    str(e),
            "findings": []
        }
    except Exception as e:
        return {
            "ip":       ip,
            "error":    str(e),
            "findings": []
        }

def run(domain, ips):
    """
    Main entry point — looks up all IPs associated with the domain.
    Takes the IP list from dns_enum results so we don't re-resolve.
    """
    print(f"  [Shodan] Looking up {len(ips)} IPs for {domain}...")

    if not ips:
        print("  [Shodan] No IPs to look up")
        return {"domain": domain, "results": [], "findings": []}

    api     = shodan.Shodan(API_KEY)
    results = []

    # Only look up IPv4 — Shodan free tier doesn't support IPv6
    ipv4s = [ip for ip in ips if ":" not in ip]

    for ip in ipv4s:
        print(f"  [Shodan] Querying {ip}...")
        result = lookup_ip(api, ip)
        results.append(result)

    # Flatten all findings
    all_findings = []
    for r in results:
        all_findings.extend(r.get("findings", []))

    cve_count       = sum(1 for f in all_findings if f["type"] == "CVE")
    high_risk_count = sum(1 for f in all_findings if f["type"] == "HIGH_RISK_PORT")

    print(f"  [Shodan] CVEs found: {cve_count}")
    print(f"  [Shodan] High risk ports: {high_risk_count}")

    return {
        "domain":   domain,
        "results":  results,
        "findings": all_findings,
    }