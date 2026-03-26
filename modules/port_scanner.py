import socket
import concurrent.futures
from datetime import datetime

# Port list — top ports most relevant to web app and network pentesting
COMMON_PORTS = {
    21:   "FTP",
    22:   "SSH",
    23:   "Telnet",
    25:   "SMTP",
    53:   "DNS",
    80:   "HTTP",
    110:  "POP3",
    111:  "RPC",
    135:  "MSRPC",
    139:  "NetBIOS",
    143:  "IMAP",
    443:  "HTTPS",
    445:  "SMB",
    993:  "IMAPS",
    995:  "POP3S",
    1723: "PPTP VPN",
    1433: "MSSQL",
    1521: "Oracle DB",
    3306: "MySQL",
    3389: "RDP",
    4444: "Metasploit default",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    7000: "Cassandra",
    8080: "HTTP Alternate",
    8443: "HTTPS Alternate",
    8888: "HTTP Dev Server",
    9200: "Elasticsearch",
    9300: "Elasticsearch cluster",
    27017:"MongoDB",
    27018:"MongoDB",
}

HIGH_RISK = {23, 445, 3389, 4444, 6379, 9200, 27017, 1433, 3306, 5432, 5900}
MEDIUM_RISK = {21, 22, 25, 80, 8080, 8443, 8888, 1521, 7000}

def scan_port(ip, port, timeout=1.5):
    """Attempt a TCP connection to determine if port is open."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((ip, port))
        sock.close()
        return port if result == 0 else None
    except Exception:
        return None

def grab_banner(ip, port, timeout=2):
    """Attempt to grab a service banner from an open port."""
    import ssl
    try:
        # Use SSL for known HTTPS ports
        if port in (443, 8443):
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            sock = socket.create_connection((ip, port), timeout=timeout)
            sock = context.wrap_socket(sock, server_hostname=ip)
        else:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            sock.connect((ip, port))

        sock.send(b"HEAD / HTTP/1.0\r\n\r\n")
        banner = sock.recv(1024).decode("utf-8", errors="ignore").strip()
        sock.close()
        return banner[:200] if banner else None
    except Exception:
        return None

def scan_ip(ip):
    """Scan all common ports on a single IP using a thread pool."""
    print(f"  [PortScan] Scanning {ip} ({len(COMMON_PORTS)} ports)...")
    open_ports = []

    with concurrent.futures.ThreadPoolExecutor(max_workers=50) as executor:
        futures = {
            executor.submit(scan_port, ip, port): port
            for port in COMMON_PORTS
        }
        for future in concurrent.futures.as_completed(futures):
            port = futures[future]
            if future.result() is not None:
                open_ports.append(port)

    open_ports.sort()

    # Grab banners for open ports
    services = []
    for port in open_ports:
        banner = grab_banner(ip, port)
        services.append({
            "port":    port,
            "service": COMMON_PORTS.get(port, "Unknown"),
            "banner":  banner,
        })

    # Generate findings
    findings = []
    for port in open_ports:
        if port in HIGH_RISK:
            findings.append({
                "type":     "HIGH_RISK_PORT",
                "severity": "HIGH",
                "detail":   f"Port {port} ({COMMON_PORTS.get(port)}) open on {ip} — high risk if internet-facing"
            })
        elif port in MEDIUM_RISK:
            findings.append({
                "type":     "SENSITIVE_PORT",
                "severity": "MEDIUM",
                "detail":   f"Port {port} ({COMMON_PORTS.get(port)}) open on {ip}"
            })

    return {
        "ip":         ip,
        "open_ports": open_ports,
        "services":   services,
        "findings":   findings,
    }

def run(domain, ips):
    """Main entry point — scans all IPv4s associated with the domain."""
    print(f"  [PortScan] Starting port scan for {domain}...")

    # IPv4 only
    ipv4s = [ip for ip in ips if ":" not in ip]

    if not ipv4s:
        print("  [PortScan] No IPv4 addresses to scan")
        return {"domain": domain, "results": [], "findings": []}

    results = []
    for ip in ipv4s:
        result = scan_ip(ip)
        results.append(result)
        print(f"  [PortScan] {ip} — {len(result['open_ports'])} open ports: {result['open_ports']}")

    all_findings = []
    for r in results:
        all_findings.extend(r.get("findings", []))

    high_count = sum(1 for f in all_findings if f["severity"] == "HIGH")
    print(f"  [PortScan] High risk ports found: {high_count}")

    return {
        "domain":   domain,
        "results":  results,
        "findings": all_findings,
    }