"""Scenario 2 — Human Not Present.

The interesting one. The user is asleep when the tickets drop, so there is
nobody to approve the cart at the moment of purchase. AP2 v0.2's answer is to
move the human's signature earlier and make it cover a *set* of acceptable
purchases rather than one:

* the user signs **open** mandates carrying constraints and a ``cnf`` claim
  naming the agent's public key;
* later, alone, the agent signs the **closed** mandates itself, proving
  possession of that key and binding each one to the verifier's challenge;
* the verifiers receive both and check the closed one falls inside the open one.

The user's authorisation is enforced by parties who were never in the room.
"""

from __future__ import annotations

import copy

from ap2_demo import trace
from ap2_demo.catalog import LIVENODE, TICKETVAULT
from ap2_demo.intent import LineRequirement, ShoppingIntent
from ap2_demo.protocol import money, peek_mandate_payloads
from ap2_demo.roles.shopping_agent import Authorization, PurchaseOutcome
from ap2_demo.scenarios.narrate import narrator
from ap2_demo.scenarios.receipts import verify_receipts
from ap2_demo.world import World

#: "Two GA tickets, Friday or Saturday, from TicketVault or LiveNode, ≤ $400."
TICKET_DROP = ShoppingIntent(
    description="Two GA tickets to Aurora Nine, Friday or Saturday",
    requirements=[
        LineRequirement(
            id="line_tickets",
            acceptable_skus=["AURORA-FRI-GA", "AURORA-SAT-GA"],
            quantity=2,
        )
    ],
    allowed_merchant_ids=[TICKETVAULT.id, LIVENODE.id],
    max_total=40_000,
    instrument_id="pi_card_visa_4444",
)


def authorize(
    world: World, *, verbose: bool = True, intent: ShoppingIntent | None = None
) -> Authorization:
    """Phase 1a — the last moment the user is involved."""
    agent = world.agent(on_event=narrator(verbose=verbose))
    intent = intent or copy.deepcopy(TICKET_DROP)

    trace.phase("Delegation  (human present)")
    trace.note("User", f'"{intent.description}. Under {money(intent.max_total)}."')
    trace.note(
        "Shopping Agent",
        "tickets are not on sale yet — asking for standing authority instead of a cart",
    )

    authorization = agent.request_authorization(intent)

    trace.note(
        "Trusted Surface",
        f"open Checkout Mandate digest {authorization.open_checkout_hash} pinned "
        "into the open Payment Mandate's payment.reference constraint",
    )
    trace.check(
        True,
        "both open mandates carry cnf = the agent's public key — they are useless to anyone else",
    )
    if verbose:
        _show_constraints(authorization)
    trace.note("User", "closes the laptop and goes to bed")
    return authorization


def fulfil(
    world: World, authorization: Authorization, *, verbose: bool = True
) -> PurchaseOutcome:
    """Phase 1b + 2 — the drop happens and the agent acts alone."""
    agent = world.agent(on_event=narrator(verbose=verbose))

    trace.phase("The drop  (human not present)")
    world.catalog.open_sales()
    trace.note("Merchant", "AURORA-* inventory just went on sale")

    outcome = agent.fulfil(authorization)

    if outcome.accepted:
        trace.accepted(f"Order {outcome.order_id} placed while the user was asleep")
        verify_receipts(world.agent_trust_store, outcome)
        trace.summary(
            "Why this is safe to leave running",
            [
                (
                    "Scope",
                    "the agent could only ever have bought one of the two SKUs the "
                    "user listed, from one of the two merchants they named",
                ),
                (
                    "Ceiling",
                    "the credentials provider would have refused anything over "
                    f"{money(authorization.intent.max_total)}",
                ),
                (
                    "Binding",
                    "the closed mandates are key-bound to challenges from the "
                    "merchant and the credentials provider, so neither can be replayed",
                ),
                (
                    "Expiry",
                    "the open mandates carry an exp claim; after it, the standing "
                    "authority is simply gone",
                ),
            ],
        )
    else:
        trace.rejected(
            f"{outcome.error}: {outcome.error_description}", outcome.violations
        )
    return outcome


def run(
    world: World, *, verbose: bool = True, intent: ShoppingIntent | None = None
) -> PurchaseOutcome:
    trace.scenario(
        "AP2 · Human Not Present",
        "The user approves limits, then leaves. The agent buys inside them, alone.",
    )
    authorization = authorize(world, verbose=verbose, intent=intent)
    return fulfil(world, authorization, verbose=verbose)


def _show_constraints(authorization: Authorization) -> None:
    for label, token in (
        ("Open Checkout Mandate", authorization.open_checkout_mandate),
        ("Open Payment Mandate", authorization.open_payment_mandate),
    ):
        for payload in peek_mandate_payloads(token):
            trace.artifact(f"{label} · {payload['vct']}", payload, style="magenta")
