#!/usr/bin/env python3
import dns.resolver
import requests
import json
import re
import argparse
import time
import socket
from urllib.parse import urlparse
import urllib3

# Disable the InsecureRequestWarning for cleaner output
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# --- Configuration ---
REQUEST_DELAY = 1
USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36"

# --- A small, representative list of known WAF/CDN ASN numbers ---
KNOWN_WAF_CDNS_ASNS = {
    'AS13335': 'Cloudflare',
    'AS16509': 'Amazon AWS',
    'AS8069': 'Microsoft',
    'AS15169': 'Google',
    'AS20940': 'Akamai',
    'AS54113': 'Fastly',
    'AS19551': 'Incapsula',
    'AS20446': 'StackPath',
    'AS18779': 'Edgecast',
    'AS11404': 'US Signal Company (Clever Cloudflare)',
}

# --- ANSI Color Codes ---
GREEN = '\033[92m'
BLUE = '\033[94m'
YELLOW = '\033[93m'
RED = '\033[91m'
CYAN = '\033[96m'
MAGENTA = '\033[95m'
ENDC = '\033[0m'

# --- Global sets to store findings ---
ALL_FOUND_IPS = set()
ALL_FOUND_HOSTNAMES = set()
TARGET_DOMAINS = set()

def clean_domain(domain_input):
    """Cleans a domain string, removing protocols and ports."""
    if not domain_input:
        return None
    # Use urlparse to handle various formats
    parsed = urlparse(domain_input)
    # If netloc is empty, it means the input was likely just 'example.com'
    hostname = parsed.netloc or parsed.path
    # Remove any remaining port numbers
    hostname = hostname.split(':')[0]
    return hostname.lower().strip()

def get_asn_and_org(ip):
    """Gets ASN and Org info for an IP."""
    try:
        url = f"http://ip-api.com/json/{ip}?fields=as,asname,org,hosting"
        response = requests.get(url, timeout=10)
        if response.status_code == 200:
            data = response.json()
            return data.get('as', '').split(' ')[0], data.get('asname', ''), data.get('hosting', False)
    except Exception:
        pass
    return None, None, False

def classify_ip(ip):
    """Classifies an IP as CDN/WAF, Cloud, or Unknown Origin."""
    asn, org, is_hosting = get_asn_and_org(ip)

    if asn in KNOWN_WAF_CDNS_ASNS:
        return 'CDN/WAF', f"{KNOWN_WAF_CDNS_ASNS[asn]} ({asn})"

    if is_hosting and any(provider in org.upper() for provider in ['AMAZON', 'GOOGLE', 'MICROSOFT', 'ORACLE', 'DIGITALOCEAN']):
        return 'Cloud', f"{org} ({asn})"

    try:
        rev_dns = socket.gethostbyaddr(ip)[0]
        if any(provider in rev_dns for provider in ['cloudflare', 'akamai', 'fastly', 'edgecast', 'incapsula']):
            return 'CDN/WAF', f"Reverse DNS: {rev_dns}"
    except socket.herror:
        pass

    return 'Origin Candidate', f"{org} ({asn})" if org else f"Unknown (ASN: {asn})"

def probe_origin_candidate(ip, domain):
    """Safely probes an IP to see if it's the origin for a domain."""
    print(f"\n{MAGENTA}--- [PROBING ORIGIN CANDIDATE: {ip}] for {domain} ---{ENDC}")

    # Check 1: Direct IP access (HTTP)
    try:
        response = requests.get(f"http://{ip}", headers={'User-Agent': USER_AGENT}, timeout=5, allow_redirects=False, verify=False)
        server_header = response.headers.get('Server', 'N/A')
        print(f"{BLUE}[*] HTTP on {ip} -> Status: {response.status_code}, Server: {server_header}{ENDC}")
        if response.status_code == 200 and 'cloudflare' not in server_header.lower():
             print(f"{GREEN}[+] Direct HTTP access successful! Potential origin.{ENDC}")
    except requests.RequestException as e:
        print(f"{RED}[-] HTTP on {ip} failed: {e}{ENDC}")

    # Check 2: Host Header Bypass (HTTP)
    try:
        response = requests.get(f"http://{ip}", headers={'Host': domain, 'User-Agent': USER_AGENT}, timeout=5, allow_redirects=False, verify=False)
        if response.status_code == 200 and len(response.content) > 1024:
            print(f"{GREEN}[+] [HOST HEADER BYPASS] HTTP request with Host: {domain} was successful!{ENDC}")
            print(f"{GREEN}[+] This is a strong indicator of the origin server!{ENDC}")
    except requests.RequestException as e:
        print(f"{RED}[-] Host Header Bypass on {ip} failed: {e}{ENDC}")

    # Check 3: TLS/SNI Bypass (HTTPS) - FIXED VERSION
    try:
        response = requests.get(f"https://{ip}", headers={'Host': domain, 'User-Agent': USER_AGENT}, timeout=5, allow_redirects=False, verify=False)
        # --- FIX: Safely access certificate information ---
        cert_info = []
        if hasattr(response, 'raw') and hasattr(response.raw, '_connection') and response.raw._connection:
            peer_cert = response.raw._connection.peer_cert
            if peer_cert:
                cert_info = peer_cert.get('subjectAltName', [])

        if any(domain in name for name, _ in cert_info):
            print(f"{GREEN}[+] [SNI BYPASS] HTTPS request to {ip} with SNI {domain} returned a valid cert!{ENDC}")
            print(f"{GREEN}[+] This is a very strong indicator of the origin server!{ENDC}")
        else:
            print(f"{BLUE}[*] HTTPS on {ip} connected, but cert did not match {domain}.{ENDC}")
    except requests.RequestException as e:
        print(f"{RED}[-] HTTPS/SNI Bypass on {ip} failed: {e}{ENDC}")
    except AttributeError:
        # This catches the specific error you saw
        print(f"{RED}[-] HTTPS/SNI Bypass on {ip} failed: Could not access certificate details.{ENDC}")


def passive_discovery(domain):
    """Gathers all IPs and hostnames using passive methods."""
    print(f"\n{CYAN}--- [PASSIVE DISCOVERY] for {domain} ---{ENDC}")
    ips = set()
    ips.update(resolve_dns(domain))
    try:
        url = f"https://crt.sh/?q=%25.{domain}&output=json"
        response = requests.get(url, timeout=15)
        if response.status_code == 200 and response.text.strip() and response.text != "[]":
            for entry in response.json():
                name_value = entry.get('name_value', '')
                for name in name_value.split('\n'):
                    sub = name.lower().strip('*.')
                    if domain in sub:
                        ALL_FOUND_HOSTNAMES.add(sub)
                        ips.update(resolve_dns(sub))
    except Exception:
        pass
    time.sleep(REQUEST_DELAY)
    return ips

def resolve_dns(hostname):
    """Resolves a hostname to its A records."""
    ips = set()
    try:
        answers = dns.resolver.resolve(hostname, 'A')
        for rdata in answers:
            ips.add(str(rdata))
    except Exception:
        pass
    return ips

def main():
    parser = argparse.ArgumentParser(description="Firewall-Aware Origin IP Finder & Bypass Tool (Fixed)")
    parser.add_argument("-f", "--file", required=True, help="File containing a list of domains/subdomains, one per line.")
    args = parser.parse_args()

    try:
        with open(args.file, 'r') as f:
            raw_domains = [line.strip() for line in f if line.strip()]
    except FileNotFoundError:
        print(f"{RED}[-] Error: File not found at {args.file}{ENDC}")
        return

    # --- Phase 1: Passive Discovery ---
    for raw_domain in raw_domains:
        domain = clean_domain(raw_domain)
        if domain:
            TARGET_DOMAINS.add(domain)
            ALL_FOUND_HOSTNAMES.add(domain)
            found_ips = passive_discovery(domain)
            ALL_FOUND_IPS.update(found_ips)
            print(f"{GREEN}[+] Found {len(found_ips)} IPs for {domain}.{ENDC}")

    # --- Phase 2: Classification and Probing ---
    print(f"\n{YELLOW}{'='*60}{ENDC}")
    print(f"{YELLOW}[*] PHASE 2: CLASSIFYING AND PROBING ALL DISCOVERED INFRASTRUCTURE{ENDC}")
    print(f"{YELLOW}{'='*60}{ENDC}")

    cdn_waf_ips = set()
    origin_candidate_ips = set()

    for ip in sorted(list(ALL_FOUND_IPS)):
        classification, details = classify_ip(ip)
        print(f"\n{CYAN}[*] Classifying {ip}: {classification} | {details}{ENDC}")

        if classification == 'CDN/WAF':
            cdn_waf_ips.add(ip)
            print(f"{YELLOW}[-] Skipping active probe of known CDN/WAF IP.{ENDC}")
        else:
            origin_candidate_ips.add(ip)
            for domain in TARGET_DOMAINS:
                probe_origin_candidate(ip, domain)
                time.sleep(0.5)

    # --- Phase 3: Final Summary ---
    print(f"\n{YELLOW}{'='*60}{ENDC}")
    print(f"{YELLOW}[*] FINAL SUMMARY{ENDC}")
    print(f"{YELLOW}{'='*60}{ENDC}")
    print(f"{RED}Known CDN/WAF IPs ({len(cdn_waf_ips)}):{ENDC}")
    for ip in sorted(list(cdn_waf_ips)):
        print(f"  - {ip}")
    print(f"\n{GREEN}Potential Origin IPs ({len(origin_candidate_ips)}):{ENDC}")
    for ip in sorted(list(origin_candidate_ips)):
        print(f"  - {ip}")
    print(f"\n{CYAN}All Hostnames Found ({len(ALL_FOUND_HOSTNAMES)}):{ENDC}")
    for host in sorted(list(ALL_FOUND_HOSTNAMES)):
        print(f"  - {host}")


if __name__ == "__main__":
    main()
