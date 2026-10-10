# modules/net_tools.py
"""
Network toolkit for LanWebScanner Reloaded:
public IP info, port scanner, ping monitor, and internet speed test.
"""

import concurrent.futures
import platform
import socket
import subprocess
import time

try:
    import requests
except ImportError:
    requests = None

try:
    from ascii_ui import info, warn, error, pause
except ImportError:
    # Allow running this module standalone for testing
    def info(msg): print(f"[+] {msg}")
    def warn(msg): print(f"[!] {msg}")
    def error(msg): print(f"[X] {msg}")
    def pause(msg="Press Enter to continue..."): input(msg)

try:
    from reporting import save_report
except ImportError:
    def save_report(tool_name, lines): return None

COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 3389, 8080, 8443]

PUBLIC_IP_SERVICES = [
    "https://ipinfo.io/json",
    "https://ipwho.is/",
    "https://ifconfig.co/json",
]


def _fetch_json(url, timeout=10):
    response = requests.get(url, timeout=timeout)
    response.raise_for_status()
    return response.json()


def get_public_ip():
    info("Fetching your public IP info...")
    if requests is None:
        error("The 'requests' package is not installed. Run: pip install -r requirements.txt")
        return

    last_error = None
    for url in PUBLIC_IP_SERVICES:
        try:
            data = _fetch_json(url)
            connection = data.get("connection") or {}
            rows = [
                f"IP Address : {data.get('ip')}",
                f"City       : {data.get('city', 'N/A')}",
                f"Region     : {data.get('region', 'N/A')}",
                f"Country    : {data.get('country', 'N/A')}",
                f"ISP        : {data.get('org') or data.get('asn_org') or connection.get('isp') or 'N/A'}",
            ]
            for row in rows:
                print(row)
            path = save_report("public_ip", rows)
            if path:
                info(f"Report saved: {path}")
            return
        except requests.exceptions.RequestException as e:
            last_error = e

    error(f"Could not fetch public IP info (are you offline?): {last_error}")


def parse_ports(user_input):
    """Parse '80,443,8000-8100' (or empty -> common ports) into a sorted int list.

    Raises ValueError with a descriptive message on malformed or out-of-range
    input (ex: '80,abc', '70000', '8000-7999')."""
    if not user_input.strip():
        return COMMON_PORTS

    ports = []
    for part in user_input.replace(" ", "").split(","):
        if not part:
            continue
        try:
            if "-" in part:
                start_text, end_text = part.split("-", 1)
                start, end = int(start_text), int(end_text)
            else:
                start = end = int(part)
        except ValueError:
            raise ValueError(f"Invalid port or range: '{part}'")

        if not (1 <= start <= end <= 65535):
            raise ValueError(f"Port(s) must be between 1 and 65535: '{part}'")
        ports.extend(range(start, end + 1))

    return sorted(set(ports))


def port_scan():
    target = input("Enter host to scan (IP or domain, Enter for 127.0.0.1): ").strip() or "127.0.0.1"
    user_ports = input(f"Enter ports (e.g. 22,80,443 or 8000-8100, Enter for common list): ").strip()
    try:
        ports = parse_ports(user_ports)
    except ValueError as e:
        warn(f"Invalid port input: {e}")
        return

    info(f"Scanning {target} on {len(ports)} port(s)...")

    def check(port):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(1)
            result = sock.connect_ex((target, port))
            sock.close()
            return port if result == 0 else None
        except Exception:
            return None

    open_ports = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=100) as pool:
        for port in pool.map(check, ports):
            if port:
                open_ports.append(port)

    if open_ports:
        info(f"{len(open_ports)} open port(s) on {target}:")
        for port in sorted(open_ports):
            print(f"  {target}:{port}  (open)")
        path = save_report("port_scan", [f"Target: {target}"] + [f"{port} open" for port in sorted(open_ports)])
        if path:
            info(f"Report saved: {path}")
    else:
        warn(f"No open ports found on {target}.")


def _ping_once(host):
    """Ping a single host once, cross-platform. Returns True if it responds."""
    system = platform.system().lower()
    count_flag = "-n" if system == "windows" else "-c"
    timeout_flag = "-w" if system == "windows" else "-W"
    timeout_val = "800" if system == "windows" else "1"

    cmd = ["ping", count_flag, "1", timeout_flag, timeout_val, host]
    try:
        return subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0
    except Exception:
        return False


def ping_monitor():
    target = input("Enter host to ping (Enter for 8.8.8.8): ").strip() or "8.8.8.8"
    interval = input("Ping interval in seconds (Enter for 2): ").strip() or "2"
    try:
        delay = max(0.5, float(interval))
    except ValueError:
        warn("Invalid interval, using 2 seconds.")
        delay = 2.0

    info(f"Monitoring {target} every {delay:g}s - press Ctrl+C to stop.\n")
    try:
        while True:
            start = time.time()
            up = _ping_once(target)
            elapsed = time.time() - start
            status = "up" if up else "DOWN"
            print(f"{time.strftime('%H:%M:%S')}  {target} is {status}  ({elapsed*1000:.0f} ms)")
            time.sleep(delay)
    except KeyboardInterrupt:
        info("Ping monitor stopped.")


def speed_test():
    info("Running speed test... this may take up to 30 seconds.")
    try:
        import speedtest

        st = speedtest.Speedtest()
        st.get_best_server()

        download_speed = st.download() / 1_000_000
        upload_speed = st.upload() / 1_000_000
        ping_result = st.results.ping

        print(f"  Ping     : {ping_result:.1f} ms")
        print(f"  Download : {download_speed:.2f} Mbps")
        print(f"  Upload   : {upload_speed:.2f} Mbps")

        path = save_report(
            "speed_test",
            [
                f"Ping     : {ping_result:.1f} ms",
                f"Download : {download_speed:.2f} Mbps",
                f"Upload   : {upload_speed:.2f} Mbps",
            ],
        )
        if path:
            info(f"Report saved: {path}")
    except Exception as e:
        error(f"Speed test failed: {e}")


def main():
    print("\n1. Public IP Info")
    print("2. Port Scanner")
    print("3. Ping monitor")
    print("4. Speed Test")
    choice = input("Choose a tool: ").strip()

    if choice == "1":
        get_public_ip()
    elif choice == "2":
        port_scan()
    elif choice == "3":
        ping_monitor()
    elif choice == "4":
        speed_test()
    else:
        warn("Invalid choice.")

    pause()


if __name__ == "__main__":
    main()