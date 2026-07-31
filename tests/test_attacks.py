"""Every attack must be refused, by the role that should be refusing it."""

from __future__ import annotations

import pytest

from ap2_demo.scenarios import attacks


@pytest.mark.parametrize("attack", attacks.ATTACKS, ids=lambda a: a.__name__)
def test_attack_is_blocked(attack):
    result = attack()
    assert result.blocked, f"{result.name} succeeded: {result.detail}"
    assert result.blocked_by != "—", "no verifier claimed the refusal"
    assert result.error, "a refusal must carry an AP2 error code"


def test_each_attack_is_caught_by_the_intended_verifier():
    """Pins *which* check fires, so a change that accidentally moves the
    enforcement to a different role shows up as a failure rather than a pass."""
    by_name = {
        result.name: result for result in (attack() for attack in attacks.ATTACKS)
    }
    expected = {
        "Unauthorised merchant": "Merchant",
        "Substituted item": "Merchant",
        "Over the ceiling": "Credentials Provider",
        "Redirected payee": "Credentials Provider",
        "Credential re-use": "Merchant Payment Processor",
        "Forged cart": "Merchant",
        "Stolen mandate": "Credentials Provider",
        "Replay": "Merchant",
        "Expired authority": "Credentials Provider",
    }
    assert {name: r.blocked_by for name, r in by_name.items()} == expected


def test_no_settlement_survives_any_attack():
    """The strongest claim the demo makes: none of this moves money."""
    for attack in attacks.ATTACKS:
        result = attack()
        assert result.blocked, result.name
