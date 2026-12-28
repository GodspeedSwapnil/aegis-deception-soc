"""Run the fixed, loopback-only Aegis demo checks from a single CLI."""
import argparse
from pathlib import Path
import subprocess
import sys

from rich.console import Console
from rich.table import Table

ROOT = Path(__file__).resolve().parents[1]
LOCAL_ORIGIN = "http://127.0.0.1:8000"
COMMANDS = {
    "customer": ("redteam.scripts.customer_baseline",),
    "recon": ("redteam.scripts.admin_decoy_demo",),
    "env": ("redteam.scripts.remaining_demos", "--scenario", "breadcrumb"),
    "apikey": ("redteam.scripts.remaining_demos", "--scenario", "apikey"),
    "canary": ("redteam.scripts.remaining_demos", "--scenario", "canary"),
    "full": ("redteam.scripts.remaining_demos", "--scenario", "combined"),
}


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        description="Run seeded Aegis localhost demo checks; no external targets."
    )
    parser.add_argument("--scenario", choices=(*COMMANDS, "all"), required=True)
    parser.add_argument("--base-url", choices=(LOCAL_ORIGIN,), default=LOCAL_ORIGIN,
                        help="Only the fixed loopback demo proxy is supported.")
    return parser.parse_args(argv)


def run_check(name):
    try:
        return subprocess.run(
            [sys.executable, "-B", "-m", *COMMANDS[name]],
            cwd=ROOT, check=False, timeout=120,
        ).returncode
    except subprocess.TimeoutExpired:
        Console().print("[red]INCONCLUSIVE: fixture check timed out.[/red]")
        return 2
    except OSError:
        Console().print("[red]INCONCLUSIVE: fixture check could not launch.[/red]")
        return 2


def main(argv=None):
    args = parse_args(argv)
    console = Console()
    selected = list(COMMANDS) if args.scenario == "all" else [args.scenario]
    table = Table(title="Aegis unified local demo results")
    table.add_column("Scenario")
    table.add_column("Result")
    statuses = []
    for name in selected:
        # Do not proceed with synthetic trap traffic when baseline fails.
        if name != "customer" and statuses and selected[0] == "customer" and statuses[0] != 0:
            table.add_row(name, "SKIPPED (baseline not verified)")
            continue
        console.print(f"[bold cyan]Scenario: {name}[/bold cyan]")
        code = run_check(name)
        statuses.append(code)
        table.add_row(name, "[green]PASS[/green]" if code == 0 else f"[red]NOT PASS ({code})[/red]")
    console.print(table)
    return next((code for code in statuses if code != 0), 0)


if __name__ == "__main__":
    raise SystemExit(main())
