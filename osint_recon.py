#!/usr/bin/env python3
"""
OSINT recon script – runs certificate transparency lookup (crt.sh),
reverse IP lookup, and host search (hackertarget) concurrently.

Usage:
    python3 osint_recon.py domain.com
or run without arguments to be prompted interactively.
"""

import sys
import json
import concurrent.futures
import requests
from typing import List, Optional

# ANSI colours for nicer terminal output
HEADER = '\033[95m'
OKBLUE = '\033[94m'
OKCYAN = '\033[96m'
OKGREEN = '\033[92m'
WARNING = '\033[93m'
FAIL = '\033[91m'
ENDC = '\033[0m'
BOLD = '\033[1m'

# Common user-agent to avoid being blocked
USER_AGENT = "Mozilla/5.0 (X11; Linux x86_64; rv:115.0) Gecko/20100101 Firefox/115.0"


def get_crtsh_subdomains(domain: str) -> List[str]:
    """
    Query crt.sh for certificate transparency entries matching %.domain
    (wildcard left-pattern). Returns a sorted list of unique subdomains.
    """
    url = "https://crt.sh/"
    params = {
        'q': f'%.{domain}',   # crt.sh interprets % as a wildcard, so %25 in URL
        'output': 'json'
    }
    headers = {'User-Agent': USER_AGENT}

    try:
        resp = requests.get(url, params=params, headers=headers, timeout=15)
        resp.raise_for_status()
        data = resp.json()
    except requests.exceptions.RequestException as e:
        print(f"{FAIL}[!] crt.sh request failed: {e}{ENDC}")
        return []
    except json.JSONDecodeError:
        print(f"{FAIL}[!] crt.sh returned invalid JSON.{ENDC}")
        return []

    subdomains = set()
    for entry in data:
        # Both 'name_value' and 'common_name' may hold useful subdomains
        name = entry.get('name_value', '')
        if name:
            # entry can contain multiple lines separated by \n
            for line in name.split('\n'):
                line = line.strip().lower()
                if line and line.endswith(domain):
                    subdomains.add(line)
    return sorted(subdomains)


def get_hackertarget_reverseip(domain: str) -> str:
    """Reverse IP lookup using HackerTarget API – returns raw text."""
    url = "https://api.hackertarget.com/reverseiplookup/"
    params = {'q': domain}
    headers = {'User-Agent': USER_AGENT}
    try:
        resp = requests.get(url, params=params, headers=headers, timeout=15)
        resp.raise_for_status()
        return resp.text.strip()
    except requests.exceptions.RequestException as e:
        return f"{FAIL}[!] Reverse IP lookup failed: {e}{ENDC}"


def get_hackertarget_hostsearch(domain: str) -> str:
    """Host search (DNS records) using HackerTarget API – returns raw text."""
    url = "https://api.hackertarget.com/hostsearch/"
    params = {'q': domain}
    headers = {'User-Agent': USER_AGENT}
    try:
        resp = requests.get(url, params=params, headers=headers, timeout=15)
        resp.raise_for_status()
        return resp.text.strip()
    except requests.exceptions.RequestException as e:
        return f"{FAIL}[!] Host search failed: {e}{ENDC}"


def print_section(title: str) -> None:
    """Print a formatted section header."""
    print(f"\n{BOLD}{HEADER}{'='*60}{ENDC}")
    print(f"{BOLD}{HEADER} {title}{ENDC}")
    print(f"{BOLD}{HEADER}{'='*60}{ENDC}\n")


def main():
    # Get target domain from command line or interactive input
    if len(sys.argv) > 1:
        target = sys.argv[1].strip()
    else:
        target = input(f"{OKCYAN}[?] Enter target domain (e.g., example.com): {ENDC}").strip()

    if not target:
        print(f"{FAIL}[!] No domain provided. Exiting.{ENDC}")
        sys.exit(1)

    # Remove leading http(s):// if user pasted a URL
    if target.startswith("http://") or target.startswith("https://"):
        from urllib.parse import urlparse
        target = urlparse(target).netloc
    # Remove trailing slash
    target = target.rstrip('/')

    print(f"{OKGREEN}[*] Gathering info for: {target}{ENDC}")

    # Run all three queries in parallel using threads
    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as executor:
        future_crt = executor.submit(get_crtsh_subdomains, target)
        future_revip = executor.submit(get_hackertarget_reverseip, target)
        future_host = executor.submit(get_hackertarget_hostsearch, target)

        # Wait for all to complete
        subdomains = future_crt.result()
        reverse_ip_text = future_revip.result()
        host_search_text = future_host.result()

    # --- Print results ---

    # 1. crt.sh subdomains
    print_section("crt.sh Subdomains (Certificate Transparency)")
    if subdomains:
        for sd in subdomains:
            print(f"  {OKBLUE}{sd}{ENDC}")
        print(f"\n{OKGREEN}[+] Found {len(subdomains)} unique subdomains{ENDC}")
    else:
        print(f"{WARNING}[i] No subdomains found or error occurred.{ENDC}")

    # 2. Reverse IP lookup
    print_section("Reverse IP Lookup (HackerTarget)")
    if reverse_ip_text and not reverse_ip_text.startswith(FAIL):
        print(reverse_ip_text)
        # Quick count of lines (domains)
        lines = [l for l in reverse_ip_text.splitlines() if l.strip()]
        print(f"\n{OKGREEN}[+] {len(lines)} domain(s) share the same IP{ENDC}")
    else:
        print(reverse_ip_text or f"{WARNING}[i] No data returned.{ENDC}")

    # 3. Host search
    print_section("Host Search (HackerTarget) – DNS A/AAAA Records")
    if host_search_text and not host_search_text.startswith(FAIL):
        print(host_search_text)
        lines = [l for l in host_search_text.splitlines() if l.strip()]
        print(f"\n{OKGREEN}[+] {len(lines)} host record(s){ENDC}")
    else:
        print(host_search_text or f"{WARNING}[i] No data returned.{ENDC}")

    print(f"\n{BOLD}{OKGREEN}[✓] Recon completed.{ENDC}")


if __name__ == '__main__':
    # Check for requests module and give a helpful message if missing
    try:
        import requests
    except ImportError:
        sys.exit(f"{FAIL}The 'requests' library is required.\nInstall it with: pip install requests{ENDC}")
    main()
