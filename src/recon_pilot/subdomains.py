"""Subdomain enumeration via DNS resolution."""
from __future__ import annotations

import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

DEFAULT_WORDLIST = Path(__file__).parent.parent.parent.parent / "wordlists" / "subdomains_small.txt"


def resolve_subdomain(subdomain: str, domain: str) -> str | None:
    """Try to resolve a subdomain. Returns FQDN if it resolves."""
    fqdn = f"{subdomain}.{domain}"
    try:
        socket.gethostbyname(fqdn)
        return fqdn
    except socket.gaierror:
        return None


def enumerate_subdomains(
    domain: str, wordlist: Path | None = None, workers: int = 30
) -> list[str]:
    """Enumerate subdomains from a wordlist."""
    wl = wordlist or DEFAULT_WORDLIST
    if not wl.exists():
        return []
    subs = wl.read_text(encoding="utf-8").strip().splitlines()
    found = []
    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = {executor.submit(resolve_subdomain, s.strip(), domain): s for s in subs}
        for future in as_completed(futures):
            result = future.result()
            if result:
                found.append(result)
    return sorted(found)
