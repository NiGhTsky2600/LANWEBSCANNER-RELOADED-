import requests
from ascii_ui import info, warn, error, pause

def get_subdomains(domain):
    url = f"https://crt.sh/?q={domain}&output=json"
    response = requests.get(url, timeout=10)
    data = response.json()

    subdomains = set()
    for entry in data:
        name = entry.get("name_value", "")
        for line in name.splitlines():
            subdomains.add(line.strip())

    return sorted(subdomains)

def main():
    domain = input("Enter a domain to look up (e.g. example.com): ").strip()

    if not domain:
        warn("No domain entered.")
        pause()
        return

    info(f"Looking up certificate records for {domain}...")

    try:
        subdomains = get_subdomains(domain)

        if subdomains:
            info(f"Found {len(subdomains)} subdomain(s):")
            for sub in subdomains:
                print(f"  {sub}")
        else:
            warn("No subdomains found.")

    except requests.exceptions.RequestException as e:
        error(f"Lookup failed: {e}")

    pause()

if __name__ == "__main__":
    main()