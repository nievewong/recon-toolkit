from datetime import datetime, timezone
import json
import os

SEVERITY_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}
SEVERITY_COLORS = {
    "HIGH":   "#e74c3c",
    "MEDIUM": "#e67e22",
    "LOW":    "#f1c40f",
    "INFO":   "#3498db",
}
SEVERITY_BG = {
    "HIGH":   "#fdf0f0",
    "MEDIUM": "#fdf6f0",
    "LOW":    "#fdfdf0",
    "INFO":   "#f0f4fd",
}

def collect_all_findings(results):
    """Pull findings from all modules and sort by severity."""
    all_findings = []
    module_map = {
        "dns":         "DNS Enumeration",
        "subdomains":  "Subdomain Enumeration",
        "fingerprint": "Fingerprinting",
        "shodan":      "Shodan",
        "osint":       "OSINT",
        "portscan": "Port Scanner",
        "cve": "CVE Lookup",
    }
    for key, label in module_map.items():
        module_results = results.get(key, {})
        for finding in module_results.get("findings", []):
            all_findings.append({**finding, "module": label})

    all_findings.sort(key=lambda x: SEVERITY_ORDER.get(x.get("severity", "INFO"), 99))
    return all_findings

def severity_badge(severity):
    color = SEVERITY_COLORS.get(severity, "#95a5a6")
    return f'<span style="background:{color};color:white;padding:2px 8px;border-radius:4px;font-size:12px;font-weight:bold;">{severity}</span>'

def severity_to_report_severity(cvss_severity):
    mapping = {
        "CRITICAL": "HIGH",
        "HIGH":     "HIGH",
        "MEDIUM":   "MEDIUM",
        "LOW":      "LOW",
    }
    return mapping.get(str(cvss_severity).upper(), "INFO")

def build_screenshot_section(screenshot_results):
    """Build a grid of screenshots for the HTML report."""
    if not screenshot_results or not screenshot_results.get("screenshots"):
        return "<p class='empty'>No screenshots captured.</p>"
    
    html = "<div style='display:grid;grid-template-columns:repeat(auto-fill,minmax(380px,1fr));gap:16px;'>"
    for s in screenshot_results.get("screenshots", []):
        # Use relative path for HTML
        rel_path = os.path.relpath(s["path"], "reports/output")
        html += f"""
        <div style="border:1px solid #e0e0e0;border-radius:8px;overflow:hidden;">
            <div style="padding:8px 12px;background:#f8f9fa;font-size:12px;
                        color:#555;border-bottom:1px solid #e0e0e0;
                        white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">
                {s['url']}
            </div>
            <a href="{rel_path}" target="_blank">
                <img src="{rel_path}" style="width:100%;display:block;" 
                     alt="{s['url']}" loading="lazy"/>
            </a>
        </div>"""
    html += "</div>"
    return html

def generate_html(domain, results):
    """Generate a full HTML report from all module results."""
    generated  = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    findings   = collect_all_findings(results)
    dns        = results.get("dns", {})
    subs       = results.get("subdomains", {})
    fp         = results.get("fingerprint", {})
    shodan     = results.get("shodan", {})
    osint      = results.get("osint", {})

    high_count   = sum(1 for f in findings if f.get("severity") == "HIGH")
    medium_count = sum(1 for f in findings if f.get("severity") == "MEDIUM")
    low_count    = sum(1 for f in findings if f.get("severity") == "LOW")
    info_count   = sum(1 for f in findings if f.get("severity") == "INFO")

    # Build findings rows
    findings_html = ""
    for f in findings:
        sev   = f.get("severity", "INFO")
        color = SEVERITY_BG.get(sev, "#fff")
        findings_html += f"""
        <tr style="background:{color}">
            <td>{severity_badge(sev)}</td>
            <td><strong>{f.get('type', '').replace('_', ' ')}</strong></td>
            <td>{f.get('module', '')}</td>
            <td>{f.get('detail', '')}</td>
        </tr>"""

    # Build technologies list
    techs = fp.get("technologies", {})
    tech_html = ""
    if techs:
        for name, data in techs.items():
            tech_html += f"<span style='background:#eaf4fb;padding:3px 10px;border-radius:12px;margin:3px;display:inline-block;font-size:13px;'>{name}</span>"
    else:
        tech_html = "<em>None detected</em>"

    # Build subdomains table
    sub_html = ""
    interesting = [s for s in subs.get("subdomains", [])
                   if any(kw in s["subdomain"] for kw in
                          ["admin","dev","staging","test","internal","vpn",
                           "api","backup","db","jenkins","gitlab","jira"])]
    for s in interesting[:20]:
        sub_html += f"""
        <tr>
            <td><code>{s['subdomain']}</code></td>
            <td>{', '.join(s['ips'])}</td>
        </tr>"""
    if not sub_html:
        sub_html = "<tr><td colspan='2'><em>No interesting subdomains found</em></td></tr>"

    # Build DNS records table
    dns_html = ""
    for record_type, values in dns.get("records", {}).items():
        if values:
            for v in values:
                dns_html += f"<tr><td><strong>{record_type}</strong></td><td><code>{v}</code></td></tr>"

    # Build OSINT section
    whois      = osint.get("whois", {})
    robots     = osint.get("robots", {}).get("robots", {})
    sec_txt    = osint.get("security_txt", {})
    emails     = osint.get("emails", [])
    breaches   = osint.get("breaches", {})

    disallowed_html = ""
    for path in robots.get("disallowed_paths", [])[:15]:
        disallowed_html += f"<li><code>{path}</code></li>"

    waf_html = f"<span style='background:#e8f8f5;padding:3px 10px;border-radius:12px;font-size:13px;'>{fp.get('waf')}</span>" if fp.get("waf") else "<em>None detected</em>"

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Recon Report — {domain}</title>
    <style>
        * {{ box-sizing: border-box; margin: 0; padding: 0; }}
        body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
                background: #f5f6fa; color: #2c3e50; line-height: 1.6; }}
        .header {{ background: linear-gradient(135deg, #1a1a2e, #16213e);
                   color: white; padding: 40px; }}
        .header h1 {{ font-size: 28px; font-weight: 700; margin-bottom: 4px; }}
        .header p {{ opacity: 0.7; font-size: 14px; }}
        .container {{ max-width: 1100px; margin: 0 auto; padding: 30px 20px; }}
        .summary-grid {{ display: grid; grid-template-columns: repeat(4, 1fr);
                         gap: 16px; margin-bottom: 30px; }}
        .summary-card {{ background: white; border-radius: 10px; padding: 20px;
                         text-align: center; box-shadow: 0 2px 8px rgba(0,0,0,0.06); }}
        .summary-card .count {{ font-size: 36px; font-weight: 700; }}
        .summary-card .label {{ font-size: 13px; color: #7f8c8d; margin-top: 4px; }}
        .card {{ background: white; border-radius: 10px; padding: 24px;
                 margin-bottom: 24px; box-shadow: 0 2px 8px rgba(0,0,0,0.06); }}
        .card h2 {{ font-size: 18px; font-weight: 600; margin-bottom: 16px;
                    padding-bottom: 10px; border-bottom: 2px solid #f0f0f0; }}
        table {{ width: 100%; border-collapse: collapse; font-size: 14px; }}
        th {{ background: #f8f9fa; padding: 10px 12px; text-align: left;
              font-weight: 600; color: #555; }}
        td {{ padding: 10px 12px; border-bottom: 1px solid #f0f0f0; vertical-align: top; }}
        tr:last-child td {{ border-bottom: none; }}
        .meta-grid {{ display: grid; grid-template-columns: 1fr 1fr;
                      gap: 12px; font-size: 14px; }}
        .meta-item {{ background: #f8f9fa; padding: 12px; border-radius: 6px; }}
        .meta-item .key {{ font-weight: 600; color: #555; font-size: 12px;
                           text-transform: uppercase; margin-bottom: 4px; }}
        code {{ background: #f0f0f0; padding: 1px 6px; border-radius: 3px;
                font-size: 13px; }}
        .tag {{ background: #eaf4fb; padding: 3px 10px; border-radius: 12px;
                margin: 3px; display: inline-block; font-size: 13px; }}
        ul {{ padding-left: 20px; }}
        li {{ margin-bottom: 4px; font-size: 14px; }}
        .empty {{ color: #95a5a6; font-style: italic; font-size: 14px; }}
    </style>
</head>
<body>
    <div class="header">
        <h1>🔍 Reconnaissance Report</h1>
        <p>Target: <strong>{domain}</strong> &nbsp;|&nbsp; Generated: {generated}</p>
    </div>
    <div class="container">

        <!-- Summary Cards -->
        <div class="summary-grid">
            <div class="summary-card">
                <div class="count" style="color:#e74c3c">{high_count}</div>
                <div class="label">High Findings</div>
            </div>
            <div class="summary-card">
                <div class="count" style="color:#e67e22">{medium_count}</div>
                <div class="label">Medium Findings</div>
            </div>
            <div class="summary-card">
                <div class="count" style="color:#f39c12">{low_count}</div>
                <div class="label">Low Findings</div>
            </div>
            <div class="summary-card">
                <div class="count" style="color:#3498db">{info_count}</div>
                <div class="label">Info Findings</div>
            </div>
        </div>

        <!-- All Findings -->
        <div class="card">
            <h2>📋 All Findings</h2>
            <table>
                <tr>
                    <th style="width:90px">Severity</th>
                    <th style="width:220px">Type</th>
                    <th style="width:160px">Module</th>
                    <th>Detail</th>
                </tr>
                {findings_html}
            </table>
        </div>

        <!-- Target Overview -->
        <div class="card">
            <h2>🎯 Target Overview</h2>
            <div class="meta-grid">
                <div class="meta-item">
                    <div class="key">Registrar</div>
                    {whois.get('registrar', 'N/A')}
                </div>
                <div class="meta-item">
                    <div class="key">Organisation</div>
                    {whois.get('org', 'N/A')}
                </div>
                <div class="meta-item">
                    <div class="key">Created</div>
                    {whois.get('creation_date', 'N/A')}
                </div>
                <div class="meta-item">
                    <div class="key">Expires</div>
                    {whois.get('expiry_date', 'N/A')}
                </div>
                <div class="meta-item">
                    <div class="key">WAF</div>
                    {waf_html}
                </div>
                <div class="meta-item">
                    <div class="key">Active Subdomains</div>
                    {subs.get('total_found', 0)}
                </div>
            </div>
        </div>

        <!-- Technologies -->
        <div class="card">
            <h2>🛠 Technologies Detected</h2>
            {tech_html}
        </div>

        <!-- Security Headers -->
        <div class="card">
            <h2>🔒 Security Headers</h2>
            <table>
                <tr><th>Header</th><th>Status</th></tr>
                {"".join(f"<tr><td><code>{h}</code></td><td><span style='color:#27ae60'>✓ Present</span></td></tr>" for h in fp.get('security_headers', {}).get('present', []))}
                {"".join(f"<tr><td><code>{h}</code></td><td><span style='color:#e74c3c'>✗ Missing</span></td></tr>" for h in fp.get('security_headers', {}).get('missing', []))}
            </table>
        </div>

        <!-- Interesting Subdomains -->
        <div class="card">
            <h2>🌐 Interesting Subdomains</h2>
            <table>
                <tr><th>Subdomain</th><th>IPs</th></tr>
                {sub_html}
            </table>
            <p style="font-size:13px;color:#7f8c8d;margin-top:12px;">
                Showing interesting subdomains only ({subs.get('total_found', 0)} total found)
            </p>
        </div>

        <!-- DNS Records -->
        <div class="card">
            <h2>📡 DNS Records</h2>
            <table>
                <tr><th style="width:80px">Type</th><th>Value</th></tr>
                {dns_html}
            </table>
        </div>

        <!-- OSINT -->
        <div class="card">
            <h2>🔎 OSINT</h2>
            <div class="meta-grid">
                <div class="meta-item">
                    <div class="key">Breach Exposure</div>
                    {breaches.get('breaches_found', 0)} known breaches
                </div>
                <div class="meta-item">
                    <div class="key">Emails Harvested</div>
                    {len(emails)} addresses found
                </div>
                <div class="meta-item">
                    <div class="key">Security.txt</div>
                    {'✓ Found — ' + sec_txt.get('url','') if sec_txt.get('found') else '✗ Not found'}
                </div>
                <div class="meta-item">
                    <div class="key">robots.txt</div>
                    {'✓ Found' if robots.get('found') else '✗ Not found'}
                </div>
            </div>
            {"<div style='margin-top:16px'><strong style='font-size:14px'>Disallowed Paths</strong><ul style='margin-top:8px'>" + disallowed_html + "</ul></div>" if disallowed_html else ""}
        </div>

        <!-- Shodan -->
        <div class="card">
            <h2>📡 Shodan — Exposed Services</h2>
            {"".join(f'''
            <div style="margin-bottom:16px;padding:12px;background:#f8f9fa;border-radius:6px;">
                <strong>{r.get('ip')}</strong>
                <span style="color:#7f8c8d;font-size:13px;margin-left:8px">{', '.join(filter(None, [r.get('org',''), r.get('country','')]))}</span>
                <div style="margin-top:8px">
                    {"".join(f'<span class="tag">:{s["port"]} {s["product"]}</span>' for s in r.get("services", []))}
                </div>
                {"<div style='margin-top:8px;color:#e74c3c;font-size:13px'><strong>CVEs:</strong> " + ", ".join(r.get("vulns",[])) + "</div>" if r.get("vulns") else ""}
            </div>''' for r in shodan.get('results', []))}
        </div>

        <!-- Port Scanner -->
        <div class="card">
            <h2>🔌 Port Scan Results</h2>
            {"".join(f'''
            <div style="margin-bottom:16px;padding:12px;background:#f8f9fa;border-radius:6px;">
                <strong>{r.get('ip')}</strong>
                <span style="color:#7f8c8d;font-size:13px;margin-left:8px">
                    {len(r.get('open_ports', []))} open ports
                </span>
                <div style="margin-top:8px">
                    {"".join(f'<span class="tag">:{s["port"]} {s["service"]}</span>'
                             for s in r.get("services", []))}
                </div>
                {"".join(f'''<div style="margin-top:6px;font-size:12px;color:#555;">
                    <code>:{s["port"]}</code> — {s["banner"][:100] if s.get("banner") else "No banner"}
                </div>''' for s in r.get("services", []) if s.get("banner"))}
            </div>''' for r in results.get('portscan', {}).get('results', []))}
            {('<p class="empty">No port scan results.</p>'
              if not results.get('portscan', {}).get('results') else '')}
        </div>

        <!-- CVE Lookup -->
        <div class="card">
            <h2>🛡 CVE Lookup</h2>
            {"".join(f'''
            <div style="margin-bottom:20px;">
                <div style="font-weight:600;margin-bottom:8px;">
                    {r.get('technology')}
                    <span style="font-weight:400;color:#7f8c8d;font-size:13px;margin-left:8px">
                        {r.get('total_found', 0)} total CVEs in NVD
                    </span>
                </div>
                <table>
                    <tr>
                        <th style="width:140px">CVE ID</th>
                        <th style="width:80px">CVSS</th>
                        <th style="width:90px">Severity</th>
                        <th>Description</th>
                    </tr>
                    {"".join(f'''<tr>
                        <td><a href="{cve.get('url','#')}" target="_blank" 
                               style="color:#2980b9">{cve.get('id','')}</a></td>
                        <td>{cve.get('score','N/A')}</td>
                        <td>{severity_badge(
                                severity_to_report_severity(cve.get('severity',''))
                             )}</td>
                        <td style="font-size:13px">{cve.get('description','')[:200]}</td>
                    </tr>''' for cve in r.get('top_cves', []))}
                </table>
            </div>''' for r in results.get('cve', {}).get('results', []))}
            {('<p class="empty">No CVEs found for detected technologies.</p>'
              if not results.get('cve', {}).get('results') else '')}
        </div>

        <!-- Screenshots -->
        <div class="card">
            <h2>📸 Screenshots</h2>
            {build_screenshot_section(results.get('screenshot', {}))}
        </div>

    </div>
</body>
</html>"""
    return html

def save_report(domain, results):
    """Save the HTML report to the reports/output directory."""
    os.makedirs("reports/output", exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename  = f"reports/output/{domain}_{timestamp}.html"
    html      = generate_html(domain, results)
    with open(filename, "w", encoding="utf-8") as f:
        f.write(html)
    print(f"\n  [Report] Saved to {filename}")
    return filename