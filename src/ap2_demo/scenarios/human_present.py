"""Scenario 1 — Human Present.

The user is sitting there. They see the actual cart, approve it, and the user's
own signature (in this demo, the agent provider's, on their behalf) goes onto
the closed mandates.

This is the easy case, and AP2 still earns its keep here: the merchant ends up
holding proof that a human approved *this* cart, and the processor ends up
holding proof that the same human approved *this* amount to *this* payee. Those
two facts survive the agent, the session, and the chargeback.
"""

from __future__ import annotations

from ap2_demo import trace
from ap2_demo.catalog import TICKETVAULT
from ap2_demo.messages import CartItem
from ap2_demo.protocol import money
from ap2_demo.roles.shopping_agent import PurchaseOutcome
from ap2_demo.scenarios.narrate import narrator
from ap2_demo.scenarios.receipts import verify_receipts
from ap2_demo.world import World


def run(world: World, *, verbose: bool = True) -> PurchaseOutcome:
    trace.scenario(
        "AP2 · Human Present",
        "The user approves one specific cart. Their signature lands on the closed mandates.",
    )

    # The tour merch is on general sale; the tickets have not dropped yet.
    agent = world.agent(on_event=narrator(verbose=verbose))

    trace.phase("Shopping")
    products = agent.browse(merchant_id=TICKETVAULT.id, on_sale_only=True)
    trace.table(
        f"{TICKETVAULT.name} · on sale now",
        ["sku", "item", "price"],
        [[p.sku, p.title, money(p.price)] for p in products],
    )

    trace.note("User", '"Buy me two tour hoodies."')

    trace.phase("Authorisation")
    outcome = agent.buy_now(
        merchant_id=TICKETVAULT.id,
        items=[CartItem(sku="TOUR-HOODIE-L", quantity=2)],
        instrument_id="pi_card_visa_4444",
    )

    if outcome.accepted:
        trace.accepted(f"Order {outcome.order_id} placed")
        verify_receipts(world.agent_trust_store, outcome)
        trace.summary(
            "What each party can now prove",
            [
                (
                    "Merchant",
                    "a human approved this exact cart — the Checkout Mandate "
                    "commits to the merchant's own signed Checkout JWT",
                ),
                (
                    "Processor",
                    "the same human approved this amount to this payee — the "
                    "Payment Mandate's transaction_id is that cart's digest",
                ),
                (
                    "User",
                    "nothing else can be charged with that authorisation; it "
                    "was scoped to one checkout and is now spent",
                ),
            ],
        )
    else:
        trace.rejected(
            f"{outcome.error}: {outcome.error_description}", outcome.violations
        )
    return outcome
