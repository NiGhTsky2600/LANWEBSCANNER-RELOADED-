# LanWebScanner Reloaded

LAN & Wi-Fi security scanner with network reconnaissance tools.

> **Educational & defensive use only.** Only scan networks and hosts you own
> or have explicit permission to scan.

## Features

| # | Tool | Description |
|---|------|-------------|
| 1 | LAN scanner | ARP scan (needs admin) with ping-sweep fallback, lists IP / MAC / hostname |
| 2 | Fake Wi-Fi detector | Scans nearby Wi-Fi for open networks and evil-twin candidates |
| 3 | Port scanner | Threaded TCP connect scan (host + single ports or ranges) |
| 4 | Subdomain lookup | Enumerates subdomains via crt.sh certificate transparency logs |
| 5 | Public IP info | City / region / country / ISP from ipinfo.io |
| 6 | Speed test | Download, upload, and ping via speedtest-cli |
| 7 | Ping monitor | Continuous ping with timestamps, Ctrl+C to stop |
| 8 | Reports | Opens `~/lanwebscanner/scan_reports` (all tools save reports there) |

## Requirements

- Python 3.8+
- Windows (best) or Linux/macOS — the Wi-Fi detector uses `netsh` and is
  Windows-only; the rest is cross-platform.

## Install

```bash
cd files
pip install -r requirements.txt
```

## Run

```bash
python run.py
```

or directly via the menu module:

```bash
python menu.py
```

## Notes

- The ARP LAN scan requires **admin/root** privileges. Without them it
  automatically falls back to a threaded ping sweep (may miss hosts that
  block ICMP).
- Public IP info tries several services in order (ipinfo.io, ipwho.is,
  ifconfig.co) in case one is unreachable from your network.
- The speed test can take up to 30 seconds.
- Scan reports are saved as timestamped `.txt` files under
  `~/lanwebscanner/scan_reports`.

## Project layout

```
files/
├── run.py                       # entry point
├── menu.py                      # main menu / dispatch
├── ascii_ui.py                  # banner + console helpers
├── reporting.py                 # report saving helpers
├── requirements.txt
└── modules/
    ├── lan_scanner.py           # ARP / ping LAN discovery
    ├── wifi_fake_detector.py    # evil-twin & open network detection
    ├── net_tools.py             # port scan, ping monitor, IP info, speed test
    └── crt_lookup.py            # subdomain enumeration via crt.sh
```