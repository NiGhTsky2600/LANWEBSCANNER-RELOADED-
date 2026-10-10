# ascii_ui.py
# Simple ASCII UI helpers for LanWebScanner

import os
import sys
from time import sleep

try:
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
except Exception:
    pass

BANNER = r"""
█      ███  █   █ █   █ █████ ████   ████  ███   ███  █   █ █   █ █████ ████  
█     █   █ ██  █ █   █ █     █   █ █     █     █   █ ██  █ ██  █ █     █   █ 
█     █████ █ █ █ █ █ █ ████  ████   ███  █     █████ █ █ █ █ █ █ ████  ████  
█     █   █ █  ██ ██ ██ █     █   █     █ █     █   █ █  ██ █  ██ █     █  █  
█████ █   █ █   █ █   █ █████ ████  ████   ███  █   █ █   █ █   █ █████ █   █                                      


        LAN & Wi-Fi Security Scanner
        Educational & Defensive Use Only
"""

def clear_screen():
    os.system("cls" if os.name == "nt" else "clear")

def show_banner(delay: float = 0.02):
    clear_screen()
    for line in BANNER.splitlines():
        print(line)
        sleep(delay)
    print()

def pause(msg: str = "Press Enter to continue..."):
    try:
        input(msg)
    except KeyboardInterrupt:
        print("\n[!] Interrupted by user")
        sys.exit(0)

def info(msg: str):
    print(f"[+] {msg}")

def warn(msg: str):
    print(f"[!] {msg}")

def error(msg: str):
    print(f"[X] {msg}")
