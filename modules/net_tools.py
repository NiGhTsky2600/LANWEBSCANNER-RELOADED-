import socket
import speedtest
import subprocess
import time
import requests
from ascii_ui import info, warn, error, pause

def get_public_ip():
    info("Fetching your public IP info...")
    try:
        response = requests.get("https://ipinfo.io/json", timeout=5)
        data = response.json()
        print(f"IP Address : {data.get('ip')}")
        print(f"City       : {data.get('city')}")
        print(f"Region     : {data.get('region')}")
        print(f"Country    : {data.get('country')}")
        print(f"ISP        : {data.get('org')}")
    except requests.exceptions.RequestException as e:
        error(f"Could not fetch public IP info: {e}")


def ping_monitor():
    pass

def speed_test():
    info("Running speed test... this may take up to 30 seconds.")
    try:
        st = speedtest.Speedtest()
        st.get_best_server()

        download_speed = st.download() / 1_000_000
        upload_speed = st.upload() / 1_000_000
        ping_result = st.results.ping

        print(f"  Ping     : {ping_result:.1f} ms")
        print(f"  Download : {download_speed:.2f} Mbps")
        print(f"  Upload   : {upload_speed:.2f} Mbps")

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