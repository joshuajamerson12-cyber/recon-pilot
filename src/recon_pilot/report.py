"""Output formatting for scan results."""
from __future__ import annotations

import json

from rich.console import Console
from rich.table import Table

from recon_pilot.headers import HeaderResult
from recon_pilot.scanner import PortResult

console = Console()


def print_port_table(host: str, results: list[PortResult]) -> None:
    open_ports = [r for r in results if r.state == "open"]
    table = Table(title=f"Port Scan: {host}")
    table.add_column("Port", style="cyan")
    table.add_column("State", style="green")
    table.add_column("Service", style="white")
    for r in open_ports:
        table.add_row(str(r.port), r.state, r.service)
    if not open_ports:
        console.print(f"[yellow]No open ports found on {host}[/]")
    else:
        console.print(table)


def print_header_report(result: HeaderResult) -> None:
    console.print(f"\n[bold]Header Analysis: {result.url}[/]")
    console.print(f"  Status: {result.status_code}")
    console.print(f"  Server: {result.server}")
    if result.tech_hints:
        console.print(f"  Tech: {', '.join(result.tech_hints)}")
    if result.missing_security:
        console.print(
            f"  [red]Missing security headers:[/] {', '.join(result.missing_security)}"
        )
    else:
        console.print("  [green]All recommended security headers present![/]")


def to_json(data: dict) -> str:
    return json.dumps(data, indent=2, default=str)
