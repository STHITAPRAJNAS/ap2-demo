"""Human-readable tracing of an AP2 exchange.

The point of the demo is to *watch* the mandates move between roles and see
exactly which check rejects a misbehaving agent, so the trace output is part of
the deliverable rather than debug noise.
"""

from __future__ import annotations

from contextlib import contextmanager

from rich.console import Console, Group
from rich.json import JSON
from rich.panel import Panel
from rich.rule import Rule
from rich.table import Table
from rich.text import Text

console = Console(highlight=False)

_ROLE_STYLE = {
    "Shopping Agent": "bold cyan",
    "Trusted Surface": "bold magenta",
    "Merchant": "bold green",
    "Credentials Provider": "bold yellow",
    "Merchant Payment Processor": "bold blue",
    "User": "bold white",
}


def _style(role: str) -> str:
    return _ROLE_STYLE.get(role, "bold")


def scenario(title: str, subtitle: str = "") -> None:
    console.print()
    console.print(Rule(Text(title, style="bold white on dark_blue"), style="blue"))
    if subtitle:
        console.print(Text(f"  {subtitle}", style="dim"))
    console.print()


def phase(title: str) -> None:
    console.print(Rule(Text(f" {title} ", style="bold"), style="dim", align="left"))


def hop(sender: str, receiver: str, message: str) -> None:
    """One protocol message travelling between two roles."""
    console.print(
        Text.assemble(
            ("  ", ""),
            (sender, _style(sender)),
            (" ──▶ ", "dim"),
            (receiver, _style(receiver)),
            ("  ", ""),
            (message, "white"),
        )
    )


def note(who: str, message: str) -> None:
    console.print(
        Text.assemble(("  ", ""), (who, _style(who)), ("  ", ""), (message, "dim"))
    )


def check(passed: bool, message: str) -> None:
    marker, style = ("✔", "green") if passed else ("✘", "red")
    console.print(
        Text.assemble(("    ", ""), (marker, style), (" ", ""), (message, ""))
    )


def rejected(reason: str, violations: list[str] | None = None) -> None:
    body: list = [Text(reason, style="bold red")]
    if violations:
        for violation in violations:
            body.append(Text(f"  • {violation}", style="red"))
    console.print(
        Panel(Group(*body), title="REJECTED", border_style="red", expand=False)
    )


def accepted(message: str) -> None:
    console.print(
        Panel(Text(message, style="bold green"), border_style="green", expand=False)
    )


def artifact(title: str, payload: dict | str, *, style: str = "cyan") -> None:
    """Show a signed protocol artifact — a mandate payload, a receipt, a token."""
    body = JSON.from_data(payload) if isinstance(payload, dict) else Text(payload)
    console.print(Panel(body, title=title, border_style=style, expand=False))


def token(title: str, compact: str, *, head: int = 60) -> None:
    """Show a compact SD-JWT, abbreviating the base64 so the shape is visible."""
    segments = compact.split("~~")
    lines: list[Text] = []
    labels = (
        ["open mandate (user-signed)", "closed mandate (agent-signed, key-bound)"]
        if len(segments) > 1
        else ["mandate"]
    )
    for label, segment in zip(labels, segments, strict=False):
        parts = segment.split("~")
        lines.append(Text(f"{label}:", style="bold"))
        lines.append(Text(f"  jwt         {parts[0][:head]}…", style="dim"))
        revealed = [p for p in parts[1:] if p]
        for disclosure in revealed:
            lines.append(Text(f"  disclosure  {disclosure[:head]}…", style="dim"))
        if segment.endswith(tuple("~")) is False and len(parts[-1].split(".")) == 3:
            lines.append(Text("  + key-binding JWT", style="dim italic"))
    console.print(Panel(Group(*lines), title=title, border_style="cyan", expand=False))


def table(title: str, columns: list[str], rows: list[list[str]]) -> None:
    grid = Table(
        title=title, title_style="bold", header_style="dim", box=None, pad_edge=False
    )
    for column in columns:
        grid.add_column(column)
    for row in rows:
        grid.add_row(*row)
    console.print(grid)


def summary(title: str, entries: list[tuple[str, str]]) -> None:
    grid = Table(box=None, show_header=False, pad_edge=False)
    grid.add_column(style="dim", no_wrap=True)
    grid.add_column()
    for label, value in entries:
        grid.add_row(label, value)
    console.print(Panel(grid, title=title, border_style="green", expand=False))


@contextmanager
def step(description: str):
    console.print(Text(f"\n▸ {description}", style="bold"))
    yield
