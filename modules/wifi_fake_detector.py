import subprocess
import re
from ascii_ui import info, warn, error, pause

def get_wifi_networks():
    result = subprocess.run(
        ["netsh", "wlan", "show", "networks", "mode=Bssid"],
        capture_output=True,
        text=True
    )
    return result.stdout

def parse_networks(raw_output):
    networks = []
    ssid_blocks = re.split(r"SSID \d+ : ", raw_output)[1:]

    for block in ssid_blocks:                    # <-- MISTAKE #1 (FIXED): was "for blocks in ssid_blocks:"
                                                   #     the variable name didn't match what was used below,
                                                   #     which would crash with "name 'block' is not defined"
        lines = block.strip().splitlines()
        name = lines[0].strip()

        auth_match = re.search(r"Authentication\s*:\s*(.+)", block)
        auth_type = auth_match.group(1).strip() if auth_match else "Unknown"

        networks.append({"ssid": name, "auth": auth_type})

    return networks

def detect_suspicious(networks):
    suspicious = []
    seen_ssids = {}

    for net in networks:
        ssid = net["ssid"]
        if ssid in seen_ssids:
            if seen_ssids[ssid] != net["auth"]:
                suspicious.append(
                    f"'{ssid}' appears twice with different security types ({seen_ssids[ssid]} vs {net['auth']}) - possible evil twin"
                )
        else:
            seen_ssids[ssid] = net["auth"]

        if net["auth"].strip().lower() == "open":
            suspicious.append(f"'{ssid}' is an OPEN network (no password) - use caution")

    return suspicious                             # <-- MISTAKE #2 (FIXED): this line was missing entirely.
                                                   #     Without it, the function would run but never send
                                                   #     the results back to whoever called it (returns None
                                                   #     by default), so main() would crash trying to use it.

def main():                                       # <-- MISTAKE #3 (FIXED): this whole function was missing.
    info("Scanning nearby Wi-Fi networks...")     #     That's why you got "Module has no main() function" -
    raw = get_wifi_networks()                     #     menu.py looks specifically for something called main()
    networks = parse_networks(raw)

    if not networks:
        warn("No networks found, or this Windows machine doesn't support this scan method.")
        pause()
        return

    info(f"Found {len(networks)} network(s).")

    issues = detect_suspicious(networks)

    if issues:
        warn(f"{len(issues)} suspicious finding(s):")
        for issue in issues:
            print(f"  [!] {issue}")
    else:
        info("No suspicious networks detected.")

    pause()

if __name__ == "__main__":                        # <-- also part of mistake #3, was missing along with main()
    main()