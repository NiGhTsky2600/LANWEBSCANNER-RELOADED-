# modules/lan_scanner.py
"""
LAN device scanner for LanWebScanner Reloaded.

Discovers devices on the local network using ARP requests (fast, accurate,
requires admin/root) and falls back to a threaded ping sweep if ARP scanning
isn't available (no permissions / scapy missing).

Educational & defensive use only: only scan networks you own or have
explicit permission to scan.
"""

import concurrent.futures
import ipaddress
import platform
import re
import socket
import subprocess
import sys
import time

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

try:
    from rich.console import Console
    from rich.table import Table
    console = Console()
except ImportError:
    console = None


def get_local_ip():
    """
    Find the local IPv4 address used for outbound traffic. Doesn't actually
    send packets; connects to 8.8.8.8 only to discover the active interface.
    Falls back to 127.0.0.1 if no network is available.
    """
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]
        s.close()
    except Exception:
        local_ip = "127.0.0.1"
    return local_ip


def netmask_to_prefix(netmask):
    """Convert a dotted-quad netmask like '255.255.255.0' to a prefix length (24)."""
    return int(ipaddress.IPv4Network(f"0.0.0.0/{netmask}", strict=False).prefixlen)


def _is_netmask(value):
    """True if a dotted-quad string looks like a valid IPv4 netmask."""
    try:
        parts = [int(x) for x in value.split(".")]
    except (ValueError, AttributeError):
        return False
    if len(parts) != 4 or any(not (0 <= p <= 255) for p in parts):
        return False
    bits = "".join(f"{p:08b}" for p in parts)
    remainder = bits.lstrip("1")
    return remainder == "" or set(remainder) == {"0"}


def parse_ipconfig_for_netmask(text, ip):
    """
    Extract the subnet mask from `ipconfig` output for the adapter block that
    contains `ip`. Mask values are numeric (locale-independent), so this works
    on any localized Windows. Returns the mask or None.
    """
    for block in re.split(r"(?m)^(?=\S)", text):
        if ip not in block:
            continue
        for value in re.findall(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", block):
            if value != ip and value != "0.0.0.0" and _is_netmask(value):
                return value
    return None


def parse_fib_trie_prefix(text, ip):
    """
    Parse /proc/net/fib_trie and return the netmask (dotted-quad) of the most
    specific route prefix that contains `ip`. Returns None if none matches.
    """
    target = ipaddress.IPv4Address(ip)
    networks = []
    for m in re.finditer(r"(\d{1,3}(?:\.\d{1,3}){3})/(\d+)", text):
        net = ipaddress.IPv4Network(
            f"{ipaddress.IPv4Address(m.group(1))}/{m.group(2)}", strict=False
        )
        if net.prefixlen == 32:
            continue
        if target in net:
            networks.append(net)
    if not networks:
        return None
    best = max(networks, key=lambda net: net.prefixlen)
    return str(best.netmask)


def parse_ifconfig_netmask(text, ip):
    """
    Extract the netmask for the interface holding `ip` from macOS `ifconfig`
    output. Returns a dotted-quad mask or None.
    """
    for block in re.split(r"\n(?=\S)", text):
        if ip not in block:
            continue
        mask = re.search(r"netmask\s+(0x[0-9a-fA-F]+)", block)
        if mask:
            prefix = bin(int(mask.group(1), 16)).count("1")
            return str(ipaddress.IPv4Network(f"0.0.0.0/{prefix}", strict=False).netmask)
    return None


def detect_network(local_ip=None):
    """
    Detect the actual local IPv4 network by matching the local IP to a netmask
    from the OS. Falls back to /24 (common for home/small office LANs).
    Returns an ipaddress.IPv4Network.
    """
    if local_ip is None:
        local_ip = get_local_ip()

    mask = None
    system = platform.system().lower()
    if system == "windows":
        try:
            text = subprocess.run(
                ["ipconfig"], capture_output=True, text=True, timeout=10
            ).stdout
            mask = parse_ipconfig_for_netmask(text, local_ip)
        except Exception:
            mask = None
    elif system == "linux":
        try:
            with open("/proc/net/fib_trie") as f:
                text = f.read()
            mask = parse_fib_trie_prefix(text, local_ip)
        except Exception:
            mask = None
    elif system == "darwin":
        try:
            text = subprocess.run(
                ["ifconfig"], capture_output=True, text=True, timeout=10
            ).stdout
            mask = parse_ifconfig_netmask(text, local_ip)
        except Exception:
            mask = None

    if mask and mask != "0.0.0.0":
        return ipaddress.ip_network(f"{local_ip}/{mask}", strict=False)
    return ipaddress.ip_network(f"{local_ip}/24", strict=False)


def get_local_network():
    """Return (local_ip, network) for the active local interface."""
    local_ip = get_local_ip()
    network = detect_network(local_ip)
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

    rows = []
    for d in devices:
        hostname = resolve_hostname(d["ip"])
        note = "(this device)" if d["ip"] == local_ip else ""
        rows.append((d["ip"], d["mac"], hostname, note))

    if console:
        table = Table(title=f"Discovered {len(devices)} device(s)", title_style="bold cyan")
        table.add_column("IP Address", style="bold white")
        table.add_column("MAC Address", style="bright_white")
        table.add_column("Hostname", style="green")
        table.add_column("Note", style="yellow")

        for row in rows:
            table.add_row(*row)

        console.print(table)
    else:
        print(f"\nDiscovered {len(devices)} device(s):")
        print(f"{'IP Address':<16} {'MAC Address':<20} {'Hostname'}")
        for ip, mac, hostname, _note in rows:
            print(f"{ip:<16} {mac:<20} {hostname}")

    path = save_report("lan_scan", [f"{'IP':<16} {'MAC':<20} {'Hostname':<40} {'Note'}", "=" * 80] + [f"{r[0]:<16} {r[1]:<20} {r[2]:<40} {r[3]}" for r in rows])
    if path:
        info(f"Report saved: {path}")


def discover(network):
    """
    Run an ARP scan and fall back to a ping sweep if ARP fails or returns
    nothing. Returns the list of discovered device dicts.
    """
    devices = []
    try:
        start = time.time()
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

    return devices


def main():
    info("Detecting local network...")
    local_ip, network = get_local_network()
    info(f"Local IP: {local_ip}   Subnet: {network}")
    info(f"Scanning {network.num_addresses} addresses - this may take a moment...")

    devices = discover(network)

    display_results(devices, local_ip)
    pause()


if __name__ == "__main__":
    main()
