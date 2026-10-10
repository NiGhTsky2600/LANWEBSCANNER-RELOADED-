import re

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

_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$"
)

_FORBIDDEN = ("://", "/", "?", "#", "@", "\\")


def validate_domain(domain):
    """
    Validate and normalize a domain for certificate lookup.
    Returns the lowercased, stripped domain or raises ValueError with a
    descriptive message for empty, unsafe, or malformed input.
    """
    domain = (domain or "").strip().lower()
    if not domain:
        raise ValueError("No domain entered.")
    if any(ord(c) < 32 or c.isspace() for c in domain):
        raise ValueError(f"'{domain}' contains invalid characters.")
    if any(token in domain for token in _FORBIDDEN):
        raise ValueError(f"'{domain}' must be a bare domain (e.g. example.com), not a URL or path.")
    if not _DOMAIN_RE.match(domain):
        raise ValueError(f"'{domain}' is not a valid domain name.")
    return domain


def get_subdomains(domain):
    if requests is None:
        raise RuntimeError("The 'requests' package is not installed.")
    domain = validate_domain(domain)
    response = requests.get(
        "https://crt.sh/",
        params={"q": domain, "output": "json"},
        timeout=15,
    )
    response.raise_for_status()
    try:
        data = response.json()
    except ValueError as e:
        raise RuntimeError(f"crt.sh returned an unexpected response (not JSON): {e}")

    subdomains = set()
    for entry in data:
        name = entry.get("name_value", "")
        for line in str(name).splitlines():
            subdomains.add(line.strip())

    return sorted(subdomains)


def main():
    domain = input("Enter a domain to look up (e.g. example.com): ").strip()

    try:
        domain = validate_domain(domain)
    except ValueError as e:
        warn(str(e))
        pause()
        return

    info(f"Looking up certificate records for {domain}...")

    if requests is None:
        error("The 'requests' package is not installed. Run: pip install -r requirements.txt")
        pause()
        return

    try:
        subdomains = get_subdomains(domain)

        if subdomains:
            info(f"Found {len(subdomains)} subdomain(s):")
            for sub in subdomains:
                print(f"  {sub}")
            path = save_report("crt_lookup", [f"Domain: {domain}"] + sorted(subdomains))
            if path:
                info(f"Report saved: {path}")
        else:
            warn("No subdomains found.")

    except requests.exceptions.RequestException as e:
        error(f"Lookup failed (are you offline?): {e}")
    except RuntimeError as e:
        error(f"Lookup failed: {e}")

    pause()

if __name__ == "__main__":
    main()