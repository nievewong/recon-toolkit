import requests
import time

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"

def search_cves(technology, version=None):
    """
    Query NVD for CVEs matching a technology name and optional version.
    NVD free tier allows 5 requests per 30 seconds without a key.
    """
    try:
        params = {
            "keywordSearch":  technology,
            "resultsPerPage": 5,
            "startIndex":     0,
        }
        r = requests.get(NVD_API, params=params, timeout=10,
                         headers={"User-Agent": "recon-toolkit/1.0"})

        if r.status_code == 429:
            print(f"  [CVE] Rate limited — waiting 30 seconds...")
            time.sleep(30)
            r = requests.get(NVD_API, params=params, timeout=10,
                             headers={"User-Agent": "recon-toolkit/1.0"})

        if r.status_code != 200:
            return []

        data        = r.json()
        total_found = data.get("totalResults", 0)
        cves        = []

        for item in data.get("vulnerabilities", []):
            cve  = item.get("cve", {})
            cve_id = cve.get("id", "")

            # Get CVSS score
            score    = None
            severity = None
            metrics  = cve.get("metrics", {})

            # Try CVSS v3.1 first, then v3.0, then v2
            for key in ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]:
                if key in metrics and metrics[key]:
                    m = metrics[key][0]
                    if "cvssData" in m:
                        score = m["cvssData"].get("baseScore")
                        severity = m["cvssData"].get("baseSeverity")
                        # CVSS v2 doesn't have baseSeverity — derive it from score
                        if score and not severity:
                            score = float(score)
                            if score >= 9.0:
                                severity = "CRITICAL"
                            elif score >= 7.0:
                                severity = "HIGH"
                            elif score >= 4.0:
                                severity = "MEDIUM"
                            else:
                                severity = "LOW"
                            score = str(score)
                        break

            # Get description
            descriptions = cve.get("descriptions", [])
            description  = next(
                (d["value"] for d in descriptions if d["lang"] == "en"),
                "No description available"
            )

            cves.append({
                "id":          cve_id,
                "score":       score,
                "severity":    severity,
                "description": description[:300],
                "url":         f"https://nvd.nist.gov/vuln/detail/{cve_id}",
            })

        return cves, total_found

    except Exception as e:
        return [], 0

def severity_to_finding_severity(cvss_severity):
    """Map CVSS severity to our finding severity levels."""
    mapping = {
        "CRITICAL": "HIGH",
        "HIGH":     "HIGH",
        "MEDIUM":   "MEDIUM",
        "LOW":      "LOW",
    }
    return mapping.get(str(cvss_severity).upper(), "INFO")

def run(technologies):
    """
    Main entry point — look up CVEs for all detected technologies.
    Technologies is the dict returned by the fingerprint module.
    """
    print(f"  [CVE] Looking up CVEs for {len(technologies)} detected technologies...")

    if not technologies:
        print("  [CVE] No technologies to look up")
        return {"results": [], "findings": []}

    results  = []
    findings = []

    for i, (tech_name, tech_data) in enumerate(technologies.items()):
        # Rate limit — NVD allows 5 requests per 30 seconds without API key
        if i > 0 and i % 5 == 0:
            print(f"  [CVE] Rate limit pause (5 req/30s)...")
            time.sleep(30)

        print(f"  [CVE] Searching: {tech_name}...")
        cves, total = search_cves(tech_name)

        if cves:
            results.append({
                "technology":  tech_name,
                "total_found": total,
                "top_cves":    cves,
            })

            # Flag high/critical CVEs as findings
            for cve in cves:
                if cve["score"] and float(cve["score"]) >= 7.0:
                    findings.append({
                        "type":     "CVE_FOUND",
                        "severity": severity_to_finding_severity(cve["severity"]),
                        "detail":   f"{cve['id']} (CVSS {cve['score']}) in {tech_name} — {cve['description'][:150]}"
                    })

    high_count = sum(1 for f in findings if f["severity"] == "HIGH")
    print(f"  [CVE] Technologies with CVEs: {len(results)}")
    print(f"  [CVE] High/Critical CVEs: {high_count}")

    return {
        "results":  results,
        "findings": findings,
    }