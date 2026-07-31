"""The same scenario over HTTP, with each role in its own process.

This is the test that makes the trust boundaries real rather than notional: the
merchant process cannot forge a mandate because the Trusted Surface's private
key is in a different process, and the mandates have to survive serialisation.
"""

from __future__ import annotations

import copy
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx
import pytest

from ap2_demo.config import KEY_DIR_NAME, ROLES
from ap2_demo.keys import KeyRing
from ap2_demo.scenarios import human_not_present, human_present
from ap2_demo.service import ENTRYPOINTS
from ap2_demo.world import RemoteWorld

STARTUP_TIMEOUT = 30.0


@pytest.fixture(scope="module")
def services():
    """Boot the four server roles, each holding only its own private key."""
    workdir = tempfile.mkdtemp(prefix="ap2-demo-")
    # Each service resolves its key directory relative to its own cwd, so the
    # keys have to live where the services will look for them.
    key_dir = Path(workdir) / KEY_DIR_NAME
    KeyRing.load_or_create(key_dir)
    environment = {**os.environ, "PYTHONUNBUFFERED": "1"}
    processes = [
        subprocess.Popen(
            [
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
                "error",
            ],
            cwd=workdir,
            env=environment,
        )
        for role, target in ENTRYPOINTS.items()
    ]
    try:
        _await_health(processes)
        yield key_dir
    finally:
        for process in processes:
            process.terminate()
        for process in processes:
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:  # pragma: no cover
                process.kill()
        shutil.rmtree(workdir, ignore_errors=True)


def _await_health(processes) -> None:
    deadline = time.monotonic() + STARTUP_TIMEOUT
    pending = list(ENTRYPOINTS)
    while pending and time.monotonic() < deadline:
        if any(p.poll() is not None for p in processes):
            pytest.fail("a service exited during startup")
        for role in list(pending):
            try:
                httpx.get(
                    f"{ROLES[role].base_url}/healthz", timeout=1.0
                ).raise_for_status()
                pending.remove(role)
            except Exception:
                time.sleep(0.2)
    if pending:  # pragma: no cover - only on a very slow machine
        pytest.fail(f"services did not come up: {[r.value for r in pending]}")


def test_every_service_publishes_exactly_one_public_key(services):
    for role in ENTRYPOINTS:
        jwks = httpx.get(f"{ROLES[role].base_url}/.well-known/jwks.json").json()
        assert len(jwks["keys"]) == 1
        assert jwks["keys"][0]["kid"] == ROLES[role].kid
        assert "d" not in jwks["keys"][0], "a private key leaked into the JWKS"


def test_human_present_over_http(services):
    outcome = human_present.run(RemoteWorld.connect(services), verbose=False)
    assert outcome.accepted, outcome.error_description


def test_human_not_present_over_http(services):
    world = RemoteWorld.connect(services)
    outcome = human_not_present.run(world, verbose=False)
    assert outcome.accepted, outcome.error_description
    assert outcome.checkout_mandate.count("~~") == 1


def test_the_merchant_rejects_a_mandate_bound_to_a_different_checkout(services):
    """Cross-checkout replay, over the wire."""
    from ap2_demo.messages import CartItem, CompleteCheckoutRequest
    from ap2_demo.transport import clients

    world = RemoteWorld.connect(services)
    agent = world.agent()
    world.catalog.open_sales()
    authorization = agent.request_authorization(
        copy.deepcopy(human_not_present.TICKET_DROP)
    )

    first = agent.open_checkout(
        "merchant_ticketvault", [CartItem(sku="AURORA-FRI-GA", quantity=2)]
    )
    second = agent.open_checkout(
        "merchant_ticketvault", [CartItem(sku="AURORA-FRI-GA", quantity=2)]
    )
    mandate_for_first = agent.bind_checkout_mandate(authorization, first)

    merchant, _, _ = clients()
    result = merchant.complete_checkout(
        CompleteCheckoutRequest(
            checkout_id=second.checkout_id,
            checkout_mandate=mandate_for_first,
            payment_credential="not-reached",
            open_checkout_hash=authorization.open_checkout_hash,
        )
    )
    assert not result.accepted
    assert result.refused_by == "Merchant"
