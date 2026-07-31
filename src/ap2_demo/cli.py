"""``ap2-demo`` — run the scenarios, or bring the five services up."""

from __future__ import annotations

import signal
import subprocess
import sys
import time
from enum import StrEnum
from pathlib import Path

import typer

from ap2_demo import trace
from ap2_demo.catalog import Catalog
from ap2_demo.config import KEY_DIR_NAME, ROLES, Role
from ap2_demo.keys import KeyRing
from ap2_demo.scenarios import attacks, human_not_present, human_present
from ap2_demo.world import RemoteWorld, World

app = typer.Typer(
    add_completion=False,
    help="A runnable proof-of-concept of Google's Agent Payments Protocol (AP2) v0.2.",
)


class Transport(StrEnum):
    LOCAL = "local"
    HTTP = "http"


def _world(transport: Transport):
    if transport is Transport.HTTP:
        _require_services()
        return RemoteWorld.connect()
    return World.build()


def _require_services() -> None:
    import httpx

    for role in (Role.MERCHANT, Role.CREDENTIALS_PROVIDER, Role.TRUSTED_SURFACE):
        url = f"{ROLES[role].base_url}/healthz"
        try:
            httpx.get(url, timeout=2.0).raise_for_status()
        except Exception:
            raise typer.BadParameter(
                f"{ROLES[role].display_name} is not answering at {url}. "
                "Start the services first with `ap2-demo serve`."
            ) from None


@app.command("human-present")
def human_present_cmd(
    transport: Transport = typer.Option(
        Transport.LOCAL, help="Run in-process or against the HTTP services."
    ),
    quiet: bool = typer.Option(
        False, "--quiet", help="Skip the mandate payload dumps."
    ),
) -> None:
    """A user approves one specific cart, and it settles."""
    outcome = human_present.run(_world(transport), verbose=not quiet)
    raise typer.Exit(0 if outcome.accepted else 1)


@app.command("human-not-present")
def human_not_present_cmd(
    transport: Transport = typer.Option(
        Transport.LOCAL, help="Run in-process or against the HTTP services."
    ),
    quiet: bool = typer.Option(
        False, "--quiet", help="Skip the mandate payload dumps."
    ),
    ask: str | None = typer.Option(
        None,
        "--ask",
        help='Describe the task in your own words, e.g. "two GA tickets under $400". '
        "Needs the optional llm extra and ANTHROPIC_API_KEY.",
    ),
) -> None:
    """A user approves limits, leaves, and the agent buys inside them."""
    world = _world(transport)
    intent = None
    if ask:
        from ap2_demo.planner import MissingLLMSupport, parse_intent

        try:
            intent = parse_intent(ask, Catalog(), instrument_id="pi_card_visa_4444")
        except MissingLLMSupport as exc:
            raise typer.BadParameter(str(exc)) from None
        trace.note("Shopping Agent", f"drafted limits from: {ask!r}")
    outcome = human_not_present.run(world, verbose=not quiet, intent=intent)
    raise typer.Exit(0 if outcome.accepted else 1)


@app.command("attacks")
def attacks_cmd(
    quiet: bool = typer.Option(False, "--quiet", help="Table only."),
) -> None:
    """Nine things a rogue agent tries, and what refuses each one."""
    results = attacks.run(verbose=not quiet)
    raise typer.Exit(0 if all(r.blocked for r in results) else 1)


@app.command("all")
def all_cmd(
    quiet: bool = typer.Option(
        False, "--quiet", help="Skip the mandate payload dumps."
    ),
) -> None:
    """Every scenario, in order."""
    ok = human_present.run(World.build(), verbose=not quiet).accepted
    ok &= human_not_present.run(World.build(), verbose=not quiet).accepted
    ok &= all(r.blocked for r in attacks.run(verbose=not quiet))
    raise typer.Exit(0 if ok else 1)


@app.command("keys")
def keys_cmd(
    regenerate: bool = typer.Option(
        False, "--regenerate", help="Throw the keys away and mint new ones."
    ),
) -> None:
    """Show (or regenerate) the ES256 keys the five roles sign with."""
    directory = Path.cwd() / KEY_DIR_NAME
    if regenerate and directory.exists():
        for path in directory.glob("*.jwk.json"):
            path.unlink()
    keyring = KeyRing.load_or_create(directory)
    trace.table(
        f"Signing keys · {directory}",
        ["role", "kid", "signs"],
        [
            [
                ROLES[role].display_name,
                ROLES[role].kid,
                _signs(role),
            ]
            for role in Role
        ],
    )
    _ = keyring


def _signs(role: Role) -> str:
    return {
        Role.TRUSTED_SURFACE: "mandates, after the user consents",
        Role.SHOPPING_AGENT: "closed mandates, when acting autonomously",
        Role.MERCHANT: "the Checkout JWT and Checkout Receipts",
        Role.CREDENTIALS_PROVIDER: "scoped payment credentials",
        Role.PAYMENT_PROCESSOR: "Payment Receipts",
    }[role]


@app.command("serve")
def serve_cmd(
    reload: bool = typer.Option(
        False, "--reload", help="Reload services on code changes."
    ),
) -> None:
    """Run the four server roles as separate uvicorn processes."""
    from ap2_demo.service import ENTRYPOINTS

    KeyRing.load_or_create()  # mint the keys before any service reads them
    processes: list[subprocess.Popen] = []
    trace.scenario(
        "AP2 · Services", "Four processes, four private keys, JWKS in between."
    )
    try:
        for role, target in ENTRYPOINTS.items():
            command = [
                sys.executable,
                "-m",
                "uvicorn",
                target,
                "--factory",
                "--host",
                "127.0.0.1",
                "--port",
                str(ROLES[role].port),
                "--log-level",
                "warning",
            ]
            if reload:
                command.append("--reload")
            processes.append(subprocess.Popen(command))
            trace.note(ROLES[role].display_name, ROLES[role].base_url)

        trace.console.print(
            "\n  Now run:  [bold]ap2-demo human-not-present --transport http[/bold]"
            "\n  Stop with Ctrl-C.\n"
        )
        signal.signal(signal.SIGINT, lambda *_: None)
        while all(p.poll() is None for p in processes):
            time.sleep(0.5)
    except KeyboardInterrupt:  # pragma: no cover - interactive
        pass
    finally:
        for process in processes:
            process.terminate()
        for process in processes:
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:  # pragma: no cover
                process.kill()


if __name__ == "__main__":  # pragma: no cover
    app()
