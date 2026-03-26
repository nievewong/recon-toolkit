import dns.resolver
import dns.zone
import dns.query
import dns.exception

RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "SOA", "CNAME"]

def enumerate_records(domain):
    """Query all common DNS record types for the target domain."""
    results = {}
    for record_type in RECORD_TYPES:
        try:
            answers = dns.resolver.resolve(domain, record_type)
            results[record_type] = [str(r) for r in answers]
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN,
                dns.resolver.NoNameservers, dns.exception.DNSException):
            results[record_type] = []
    return results

def attempt_zone_transfer(domain, nameservers):
    """
    Attempt a zone transfer against each nameserver.
    Zone transfers are a misconfiguration that exposes ALL DNS records.
    Should always fail on properly configured domains.
    """
    vulnerable = []
    for ns in nameservers:
        # Strip trailing dot from nameserver name
        ns_clean = ns.rstrip(".")
        try:
            zone = dns.zone.from_xfr(dns.query.xfr(ns_clean, domain, timeout=5))
            records = [str(k) for k in zone.nodes.keys()]
            vulnerable.append({
                "nameserver": ns_clean,
                "records":    records,
                "status":     "VULNERABLE"
            })
        except Exception:
            vulnerable.append({
                "nameserver": ns_clean,
                "status":     "SECURE"
            })
    return vulnerable

def get_ips(dns_records):
    """Extract all IP addresses from A records."""
    return dns_records.get("A", []) + dns_records.get("AAAA", [])

def run(domain):
    """Main entry point — runs full DNS enumeration."""
    print(f"  [DNS] Enumerating records for {domain}...")
    records = enumerate_records(domain)

    nameservers = records.get("NS", [])
    zone_transfer = attempt_zone_transfer(domain, nameservers)

    ips = get_ips(records)

    # Flag interesting findings
    findings = []
    for ns_result in zone_transfer:
        if ns_result.get("status") == "VULNERABLE":
            findings.append({
                "type":     "ZONE_TRANSFER",
                "severity": "HIGH",
                "detail":   f"Zone transfer successful on {ns_result['nameserver']}"
            })

    # Check for SPF/DMARC in TXT records
    txt_records = records.get("TXT", [])
    has_spf   = any("v=spf1" in t for t in txt_records)
    has_dmarc = any("v=DMARC1" in t for t in txt_records)

    if not has_spf:
        findings.append({
            "type":     "MISSING_SPF",
            "severity": "MEDIUM",
            "detail":   "No SPF record found — domain may be spoofable"
        })
    if not has_dmarc:
        findings.append({
            "type":     "MISSING_DMARC",
            "severity": "MEDIUM",
            "detail":   "No DMARC record found — email spoofing protection missing"
        })

    print(f"  [DNS] Found {len(ips)} IPs, {len(nameservers)} nameservers, "
          f"{len(findings)} findings")

    return {
        "domain":        domain,
        "records":       records,
        "ips":           ips,
        "zone_transfer": zone_transfer,
        "findings":      findings,
    }