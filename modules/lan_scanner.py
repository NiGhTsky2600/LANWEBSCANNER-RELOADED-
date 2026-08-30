# modules/lan_scanner.py
"""
LAN device scanner for LanWebScanner Reloaded.

Discovers devices on the local network using ARP requests (fast, accurate,
requires admin/root) and falls back to a threaded ping sweep if ARP scanning
isn't available (no permissions / scapy missing).

Educational & defensive use only: only scan networks you own or have
explicit permission to scan.
"""

import ipaddress
import platform
import socket
import subprocess
import sys
import time
import concurrent.futures

try:
    from ascii_ui import info, warn, error, pause
except ImportError:
    # Allow running this module standalone for testing
    def info(msg): print(f"[+] {msg}")
    def warn(msg): print(f"[!] {msg}")
    def error(msg): print(f"[X] {msg}")
    def pause(msg="Press Enter to continue..."): input(msg)

try:
    from rich.console import Console
    from rich.table import Table
    console = Console()
except ImportError:
    console = None


def get_local_network():
    """
    Best-effort detection of the local IPv4 address and its /24 subnet.
    Returns (local_ip, network) where network is an ipaddress.IPv4Network.
    """
    try:
        # Doesn't actually send packets; just used to find the outbound-facing IP
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]
        s.close()
    except Exception:
        local_ip = "127.0.0.1"

    # Assume a /24, which covers the vast majority of home & small office LANs
    network = ipaddress.ip_network(f"{local_ip}/24", strict=False)
    return local_ip, network


def arp_scan(network, timeout=2):
    """
    ARP scan using scapy. Requires admin/root privileges.
    Returns a list of dicts: {"ip": ..., "mac": ...}
    """
    from scapy.all import ARP, Ether, srp

    arp = ARP(pdst=str(network))
    ether = Ether(dst="ff:ff:ff:ff:ff:ff")
    packet = ether / arp

    result = srp(packet, timeout=timeout, verbose=0)[0]

    devices = []
    for sent, received in result:
        devices.append({"ip": received.psrc, "mac": received.hwsrc})
    return sorted(devices, key=lambda d: ipaddress.ip_address(d["ip"]))


def _ping_host(ip):
    """Ping a single host once, cross-platform. Returns True if it responds."""
    system = platform.system().lower()
    count_flag = "-n" if system == "windows" else "-c"
    timeout_flag = "-w" if system == "windows" else "-W"
    timeout_val = "800" if system == "windows" else "1"

    cmd = ["ping", count_flag, "1", timeout_flag, timeout_val, str(ip)]
    try:
        result = subprocess.run(
            cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
        return result.returncode == 0
    except Exception:
        return False


def ping_sweep(network, max_workers=100):
    """
    Fallback discovery method: threaded ping sweep across the subnet.
    Doesn't require admin privileges. Slower and less reliable than ARP
    (some hosts/firewalls block ICMP), but works everywhere.
    Returns a list of dicts: {"ip": ..., "mac": "N/A"}
    """
    hosts = [str(ip) for ip in network.hosts()]
    alive = []

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
        future_to_ip = {pool.submit(_ping_host, ip): ip for ip in hosts}
        for future in concurrent.futures.as_completed(future_to_ip):
            ip = future_to_ip[future]
            try:
                if future.result():
                    alive.append({"ip": ip, "mac": "N/A"})
            except Exception:
                pass

    return sorted(alive, key=lambda d: ipaddress.ip_address(d["ip"]))


def resolve_hostname(ip):
    """Best-effort reverse DNS lookup. Returns hostname or 'Unknown'."""
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return "Unknown"


def display_results(devices, local_ip):
    if not devices:
        warn("No devices found. Try running with admin/root privileges for ARP scanning.")
        return

    if console:
        table = Table(title=f"Discovered {len(devices)} device(s)", title_style="bold cyan")
        table.add_column("IP Address", style="bold white")
        table.add_column("MAC Address", style="bright_white")
        table.add_column("Hostname", style="green")
        table.add_column("Note", style="yellow")

        for d in devices:
            hostname = resolve_hostname(d["ip"])
            note = "(this device)" if d["ip"] == local_ip else ""
            table.add_row(d["ip"], d["mac"], hostname, note)

        console.print(table)
    else:
        print(f"\nDiscovered {len(devices)} device(s):")
        print(f"{'IP Address':<16} {'MAC Address':<20} {'Hostname'}")
        for d in devices:
            hostname = resolve_hostname(d["ip"])
            print(f"{d['ip']:<16} {d['mac']:<20} {hostname}")


def main():
    info("Detecting local network...")
    local_ip, network = get_local_network()
    info(f"Local IP: {local_ip}   Subnet: {network}")
    info(f"Scanning {network.num_addresses} addresses — this may take a moment...")

    start = time.time()
    devices = []

    try:
        devices = arp_scan(network)
        info(f"ARP scan complete in {time.time() - start:.1f}s")
    except PermissionError:
        warn("ARP scan requires admin/root privileges. Falling back to ping sweep...")
    except ImportError:
        warn("scapy not available. Falling back to ping sweep...")
    except Exception as e:
        warn(f"ARP scan failed ({e}). Falling back to ping sweep...")

    if not devices:
        start = time.time()
        devices = ping_sweep(network)
        info(f"Ping sweep complete in {time.time() - start:.1f}s")

    display_results(devices, local_ip)
    pause()


if __name__ == "__main__":
    main()
