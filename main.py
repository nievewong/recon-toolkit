import json
import sys
import argparse
from datetime import datetime, timezone
from modules.dns_enum import run as dns_run
from modules.subdomain import run as subdomain_run
from modules.fingerprint import run as fingerprint_run
from modules.shodan_recon import run as shodan_run
from modules.osint import run as osint_run
from modules.port_scanner import run as portscan_run
from modules.cve_lookup import run as cve_run
from modules.screenshot import run as screenshot_run
from reports.generator import save_report

ALL_MODULES = ["dns", "subdomain", "fingerprint", "shodan", "portscan", "cve", "osint", "screenshot"]

def parse_args():
    parser = argparse.ArgumentParser(
        description="Recon Toolkit — automated target reconnaissance",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
examples:
  python3 main.py apple.com
  python3 main.py apple.com --modules dns,fingerprint,shodan
  python3 main.py apple.com --skip subdomain
  python3 main.py apple.com --json
  python3 main.py apple.com --modules dns,shodan --json
        """
    )
    parser.add_argument("domain", help="Target domain to recon")
    parser.add_argument(
        "--modules", "-m",
        help=f"Comma-separated list of modules to run (default: all). Options: {', '.join(ALL_MODULES)}",
        default=None
    )
    parser.add_argument(
        "--skip", "-s",
        help="Comma-separated list of modules to skip",
        default=None
    )
    parser.add_argument(
        "--json", "-j",
        help="Save raw results as JSON in addition to HTML report",
        action="store_true"
    )
    parser.add_argument(
        "--no-report",
        help="Skip HTML report generation (useful when only --json is needed)",
        action="store_true"
    )
    return parser.parse_args()

def resolve_modules(args):
    """Work out which modules to run based on --modules and --skip flags."""
    if args.modules:
        requested = [m.strip() for m in args.modules.split(",")]
        invalid   = [m for m in requested if m not in ALL_MODULES]
        if invalid:
            print(f"[!] Unknown modules: {', '.join(invalid)}")
            print(f"    Valid options: {', '.join(ALL_MODULES)}")
            sys.exit(1)
        modules = requested
    else:
        modules = ALL_MODULES.copy()

    if args.skip:
        skip = [m.strip() for m in args.skip.split(",")]
        modules = [m for m in modules if m not in skip]

    return modules

def run_recon(domain, modules, save_json=False, no_report=False):
    print(f"\n{'='*60}")
    print(f"  RECON TOOLKIT — {domain}")
    print(f"  Modules: {', '.join(modules)}")
    print(f"{'='*60}\n")

    results  = {}
    dns_data = None

    if "dns" in modules:
        print("=== DNS ENUMERATION ===")
        dns_data = dns_run(domain)
        results["dns"] = dns_data

    if "subdomain" in modules:
        print("\n=== SUBDOMAIN ENUMERATION ===")
        results["subdomains"] = subdomain_run(domain)

    if "fingerprint" in modules:
        print("\n=== FINGERPRINTING ===")
        results["fingerprint"] = fingerprint_run(domain)

    if "shodan" in modules:
            print("\n=== SHODAN ===")
            import re
            if re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', domain):
                ips = [domain]
            else:
                ips = dns_data["ips"] if dns_data else []
                if not ips and "dns" not in modules:
                    ips = dns_run(domain)["ips"]
            results["shodan"] = shodan_run(domain, ips)

    if "portscan" in modules:
            print("\n=== PORT SCAN ===")
            import re
            # If domain is already an IP, use it directly
            if re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', domain):
                ips = [domain]
            else:
                ips = dns_data["ips"] if dns_data else []
                if not ips and "dns" not in modules:
                    ips = dns_run(domain)["ips"]
            results["portscan"] = portscan_run(domain, ips)
    
    if "cve" in modules:
        print("\n=== CVE LOOKUP ===")
        techs = results.get("fingerprint", {}).get("technologies", {})
        if not techs and "fingerprint" not in modules:
            print("  [CVE] Running fingerprint first to detect technologies...")
            fp = fingerprint_run(domain)
            results["fingerprint"] = fp
            techs = fp.get("technologies", {})
        results["cve"] = cve_run(techs)

    if "osint" in modules:
        print("\n=== OSINT ===")
        results["osint"] = osint_run(domain)

    if "screenshot" in modules:
        print("\n=== SCREENSHOTS ===")
        subs = results.get("subdomains", {}).get("subdomains", [])
        results["screenshot"] = screenshot_run(domain, subs)

    # Count total findings
    total_findings = sum(
        len(r.get("findings", [])) for r in results.values()
    )
    print(f"\n{'='*60}")
    print(f"  SCAN COMPLETE — {total_findings} total findings")
    print(f"{'='*60}")

    # Save JSON output
    if save_json:
        import os
        os.makedirs("reports/output", exist_ok=True)
        timestamp   = datetime.now().strftime("%Y%m%d_%H%M%S")
        json_path   = f"reports/output/{domain}_{timestamp}.json"
        with open(json_path, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=2, default=str)
        print(f"  [JSON] Saved to {json_path}")

    # Save HTML report
    if not no_report:
        report_path = save_report(domain, results)
        print(f"  Open in browser: open {report_path}")

    return results

if __name__ == "__main__":
    args    = parse_args()
    modules = resolve_modules(args)
    run_recon(args.domain, modules, save_json=args.json, no_report=args.no_report)