import os
import re
from pathlib import Path
from playwright.sync_api import sync_playwright, TimeoutError as PlaywrightTimeout

SCREENSHOT_DIR = "reports/output/screenshots"

def sanitize_filename(name):
    """Convert a URL/domain into a safe filename."""
    return re.sub(r'[^\w\-.]', '_', name)

def take_screenshot(browser, url, output_path, timeout=10000):
    """Take a screenshot of a single URL."""
    try:
        page = browser.new_page(
            viewport={"width": 1280, "height": 800},
            ignore_https_errors=True,
        )
        page.goto(url, timeout=timeout, wait_until="domcontentloaded")
        page.screenshot(path=output_path, full_page=False)
        page.close()
        return True
    except PlaywrightTimeout:
        return False
    except Exception:
        return False

def run(domain, subdomains=None, max_screenshots=20):
    """
    Take screenshots of the main domain and interesting subdomains.
    Limits to max_screenshots to avoid running forever on large scope.
    """
    print(f"  [Screenshot] Starting screenshot capture for {domain}...")
    os.makedirs(SCREENSHOT_DIR, exist_ok=True)

    # Build target list — main domain first, then interesting subdomains
    interesting_keywords = [
        "admin", "dev", "staging", "test", "internal", "vpn",
        "api", "backup", "db", "jenkins", "gitlab", "jira",
        "confluence", "kibana", "portal", "login", "auth"
    ]

    def is_local(domain):
        return domain in ("localhost", "127.0.0.1") or domain.startswith("192.168.") or domain.startswith("10.")

    targets = [f"http://{domain}" if is_local(domain) else f"https://{domain}"]

    if subdomains:
        interesting = [
            s["subdomain"] for s in subdomains
            if any(kw in s["subdomain"] for kw in interesting_keywords)
        ]
        # Add interesting subdomains first, then fill with others up to limit
        for sub in interesting:
            if len(targets) < max_screenshots:
                targets.append(f"https://{sub}")

        if len(targets) < max_screenshots:
            for s in subdomains:
                sub = s["subdomain"]
                url = f"https://{sub}"
                if url not in targets and len(targets) < max_screenshots:
                    targets.append(url)

    print(f"  [Screenshot] Capturing {len(targets)} targets (max {max_screenshots})...")

    results  = []
    success  = 0
    failed   = 0

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)

        for i, url in enumerate(targets):
            filename    = sanitize_filename(url.replace("https://", "")) + ".png"
            output_path = os.path.join(SCREENSHOT_DIR, filename)

            print(f"  [Screenshot] ({i+1}/{len(targets)}) {url}...")
            ok = take_screenshot(browser, url, output_path)

            if ok:
                success += 1
                results.append({
                    "url":      url,
                    "path":     output_path,
                    "filename": filename,
                    "status":   "success",
                })
            else:
                failed += 1
                results.append({
                    "url":    url,
                    "status": "failed",
                })

        browser.close()

    print(f"  [Screenshot] Done — {success} captured, {failed} failed")

    return {
        "domain":       domain,
        "total":        len(targets),
        "success":      success,
        "failed":       failed,
        "screenshots":  [r for r in results if r["status"] == "success"],
        "findings":     [],
    }