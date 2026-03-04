"""CLI entry point for Recon Pilot."""
import click
from rich.console import Console

from recon_pilot import __version__

console = Console()


@click.group()
@click.version_option(version=__version__)
def main():
    """Recon Pilot — automated reconnaissance toolkit."""


@main.command()
@click.argument("host")
@click.option("--timeout", "-t", default=1.0, help="Timeout per port in seconds")
def scan(host: str, timeout: float):
    """Scan common ports on a host."""
    from recon_pilot.report import print_port_table
    from recon_pilot.scanner import scan_host

    console.print(f"[bold]Scanning {host}...[/]")
    results = scan_host(host, timeout=timeout)
    print_port_table(host, results)


@main.command()
@click.argument("url")
def headers(url: str):
    """Analyze HTTP headers of a URL."""
    from recon_pilot.headers import analyze_headers
    from recon_pilot.report import print_header_report

    result = analyze_headers(url)
    print_header_report(result)


@main.command()
@click.argument("domain")
def subdomains(domain: str):
    """Enumerate subdomains of a domain."""
    from recon_pilot.subdomains import enumerate_subdomains

    console.print(f"[bold]Enumerating subdomains of {domain}...[/]")
    found = enumerate_subdomains(domain)
    if found:
        for s in found:
            console.print(f"  [green]✓[/] {s}")
        console.print(f"\n[bold]{len(found)} subdomains found.[/]")
    else:
        console.print("[yellow]No subdomains found.[/]")


if __name__ == "__main__":
    main()
