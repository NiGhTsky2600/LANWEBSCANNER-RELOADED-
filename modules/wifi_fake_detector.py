# modules/wifi_fake_detector.py
"""
Detects potentially unsafe nearby Wi-Fi networks using `netsh wlan show
networks mode=Bssid`.

Parsing is locale-tolerant: SSID headers and BSSID MAC addresses are matched
by structure rather than English labels, and the authentication label is
matched against common spellings (English, French, German, Italian, Spanish,
Portuguese). Unknown labels degrade to 'Unknown' instead of crashing.

The evil-twin heuristic compares BSSIDs: the same SSID with different security
types is only flagged when it is broadcast by *different* access points.
"""

import re
import subprocess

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

# Matches lines like 'Authentication : WPA2-Personal' using a label that
# contains an auth word in any supported language ('Authentication',
# 'Authentification', 'Authentifizierung', 'Autenticazione', ...).
_AUTH_RE = re.compile(
    r"(?im)^\s*[^:\n]*[aa]uth?ent[a-z\u00e0-\u024f]*\s*:\s*(.+?)\s*$"
)

_SSID_HEADER_RE = re.compile(r"(?im)^\s*SSID\s+\d+\s*:\s*(.+?)\s*$")

_MAC_RE = re.compile(r"(?i)(?:[0-9a-f]{2}:){5}[0-9a-f]{2}")

UNKNOWN_AUTH = "Unknown"

_LOCALIZED_OPEN = {
    "ouverture", "ouvert",          # French
    "offen",                        # German
    "aperto",                       # Italian
    "abierto",                      # Spanish
    "aberto",                       # Portuguese
    "otvoren",                      # Croatian
}


def get_wifi_networks():
    result = subprocess.run(
        ["netsh", "wlan", "show", "networks", "mode=Bssid"],
        capture_output=True,
        text=True,
    )
    return result.stdout


def extract_auth(block):
    """Best-effort authentication type for one SSID block. Never raises."""
    match = _AUTH_RE.search(block)
    if not match:
        return UNKNOWN_AUTH
    return match.group(1).strip()


def extract_bssids(block):
    """Return the list of BSSID MAC addresses found in one SSID block."""
    return [mac.lower() for mac in _MAC_RE.findall(block)]


def parse_networks(raw_output):
    """
    Parse `netsh wlan show networks mode=Bssid` output into per-network dicts:
    {"ssid", "auth", "bssids": [mac, ...]}. Locale-tolerant parsing.
    """
    networks = []
    chunks = _SSID_HEADER_RE.split(raw_output)
    # chunks[0] is the pre-header text; then (name, block) pairs follow.
    for i in range(1, len(chunks), 2):
        name = chunks[i].strip()
        block = chunks[i + 1] if i + 1 < len(chunks) else ""
        networks.append({
            "ssid": name,
            "auth": extract_auth(block),
            "bssids": extract_bssids(block),
        })
    return networks


def _is_open_auth(auth_text):
    """True if the auth value indicates an open (passwordless) network."""
    value = (auth_text or "").strip().lower()
    if "open" in value:
        return True
    if "no " in value and any(k in value for k in ("auth", "security", "encryption")):
        return True
    return value in _LOCALIZED_OPEN


def _meaningful_auth(auth_text):
    return bool(auth_text) and auth_text != UNKNOWN_AUTH


def detect_suspicious(networks):
    """
    Analyze parsed networks. Returns (issues, notes):
      issues - warnings worth surfacing (open networks, evil-twin candidates)
      notes  - informational messages without triggering a hard suspicion flag
    """
    issues = []
    notes = []

    for net in networks:
        if _is_open_auth(net["auth"]):
            issues.append(
                f"'{net['ssid']}' is an OPEN network (no password) - use caution"
            )

    by_ssid = {}
    for net in networks:
        by_ssid.setdefault(net["ssid"], []).append(net)

    for ssid, entries in by_ssid.items():
        known = [e for e in entries if _meaningful_auth(e["auth"])]
        if len(known) < 2:
            continue

        for i in range(len(known)):
            for j in range(i + 1, len(known)):
                a, b = known[i], known[j]
                if a["auth"] == b["auth"]:
                    continue

                bssids_a, bssids_b = set(a["bssids"]), set(b["bssids"])
                if not bssids_a or not bssids_b:
                    notes.append(
                        f"'{ssid}' appears with different security types "
                        f"({a['auth']} vs {b['auth']}) but BSSID info is "
                        "unavailable - could not verify if it is a different "
                        "access point"
                    )
                elif bssids_a == bssids_b:
                    notes.append(
                        f"'{ssid}' appears with different security types "
                        f"({a['auth']} vs {b['auth']}) from the same access "
                        "point - not treating as suspicious"
                    )
                elif bssids_a.isdisjoint(bssids_b):
                    issues.append(
                        f"'{ssid}' appears twice with different security types "
                        f"({a['auth']} vs {b['auth']}) from different access "
                        "points - possible evil twin"
                    )

    return _dedupe(issues), _dedupe(notes)


def _dedupe(items):
    seen = set()
    unique = []
    for item in items:
        if item not in seen:
            seen.add(item)
            unique.append(item)
    return unique


def main():
    info("Scanning nearby Wi-Fi networks...")
    try:
        raw = get_wifi_networks()
    except (FileNotFoundError, OSError):
        error("Wi-Fi scanning requires Windows with 'netsh' - not available on this system.")
        pause()
        return
    networks = parse_networks(raw)

    if not networks:
        warn("No networks found, or this Windows machine doesn't support this scan method.")
        pause()
        return

    info(f"Found {len(networks)} network(s).")

    issues, notes = detect_suspicious(networks)

    if issues:
        warn(f"{len(issues)} suspicious finding(s):")
        for issue in issues:
            print(f"  [!] {issue}")

    for note in notes:
        print(f"  [i] {note}")

    if not issues:
        info("No suspicious networks detected.")

    report_lines = [
        f"{net['ssid']} ({net['auth']}) - BSSID(s): "
        f"{', '.join(net['bssids']) if net['bssids'] else 'unknown'}"
        for net in networks
    ]
    if issues:
        report_lines += ["", "Suspicious findings:"] + issues
    if notes:
        report_lines += ["", "Notes:"] + notes

    path = save_report("wifi_scan", report_lines)
    if path:
        info(f"Report saved: {path}")

    pause()


if __name__ == "__main__":
    main()