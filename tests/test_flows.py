"""The two AP2 modes, end to end."""

from __future__ import annotations

import pytest

from ap2_demo.catalog import TICKETVAULT
from ap2_demo.messages import CartItem
from ap2_demo.roles.trusted_surface import ConsentDenied, always_decline
from ap2_demo.scenarios import human_not_present, human_present
from ap2_demo.world import World


def test_human_present_settles(world: World):
    outcome = human_present.run(world, verbose=False)
    assert outcome.accepted
    assert outcome.order_id
    assert outcome.checkout_receipt_jwt and outcome.payment_receipt_jwt


def test_human_present_mandates_are_not_chains(world: World):
    """The user signed the closed mandates directly, so there is no delegation."""
    outcome = human_present.run(world, verbose=False)
    assert "~~" not in outcome.checkout_mandate
    assert "~~" not in outcome.payment_mandate


def test_human_not_present_settles(world: World):
    outcome = human_not_present.run(world, verbose=False)
    assert outcome.accepted
    assert outcome.order_id


def test_human_not_present_presents_a_two_hop_chain(world: World):
    outcome = human_not_present.run(world, verbose=False)
    assert outcome.checkout_mandate.count("~~") == 1, "open ~~ closed"
    assert outcome.payment_mandate.count("~~") == 1


def test_money_moves_exactly_once(world: World):
    outcome = human_not_present.run(world, verbose=False)
    settlements = world.payment_processor.settlements
    assert len(settlements) == 1
    assert settlements[0].amount == outcome.session.total_amount


def test_the_agent_buys_the_cheaper_of_two_allowed_merchants(world: World):
    """The user allowed two sellers; the agent must pick on price, not habit."""
    outcome = human_not_present.run(world, verbose=False)
    assert outcome.session.merchant.id == TICKETVAULT.id  # 2 × $165 beats 2 × $172


def test_declining_at_the_trusted_surface_stops_everything():
    """No consent, no signature, no purchase — and no charge to explain later."""
    world = World.build(consent=always_decline)
    agent = world.agent()
    with pytest.raises(ConsentDenied):
        agent.buy_now(
            merchant_id=TICKETVAULT.id,
            items=[CartItem(sku="TOUR-HOODIE-L", quantity=1)],
        )
    assert world.payment_processor.settlements == []


def test_the_consent_screen_shows_the_real_amount(world: World):
    """A surface that renders a friendlier number than it signs is the bug AP2 exists to prevent."""
    outcome = human_present.run(world, verbose=False)
    screen = world.trusted_surface.screens[-1]
    total = next(row.value for row in screen.rows if row.label == "Total")
    assert total == f"${outcome.session.total_amount / 100:,.2f}"
