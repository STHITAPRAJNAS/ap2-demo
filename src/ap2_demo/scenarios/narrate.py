"""Turns Shopping Agent events into the terminal walkthrough."""

from __future__ import annotations

from ap2_demo import trace
from ap2_demo.protocol import money, peek_mandate_payloads

AGENT = "Shopping Agent"
SURFACE = "Trusted Surface"
MERCHANT = "Merchant"
PROVIDER = "Credentials Provider"
PROCESSOR = "Merchant Payment Processor"


def narrator(*, verbose: bool = True):
    """Build an ``on_event`` callback for :class:`ShoppingAgent`."""

    def narrate(kind: str, data: dict) -> None:
        if kind == "checkout_created":
            session = data["session"]
            trace.hop(
                AGENT,
                MERCHANT,
                f"create checkout at {session.merchant.name} "
                f"({money(session.total_amount, session.currency)})",
            )
            trace.hop(
                MERCHANT,
                AGENT,
                "merchant-signed Checkout JWT + single-use challenge",
            )
            trace.table(
                "",
                ["item", "qty", "line total"],
                [
                    [
                        line.title,
                        str(line.quantity),
                        money(line.total, session.currency),
                    ]
                    for line in session.line_items
                ],
            )
            trace.note(
                MERCHANT,
                f"checkout_hash = {session.checkout_hash}",
            )

        elif kind == "consent_requested":
            screen = data["screen"]
            trace.table(
                f"Trusted Surface · {screen.title}",
                ["", ""],
                [[row.label, row.value] for row in screen.rows],
            )

        elif kind == "mandates_signed":
            signed = data["signed"]
            mode = data["mode"]
            trace.hop(
                AGENT,
                SURFACE,
                "mandate content for approval"
                + (" (open — a set of limits)" if mode == "autonomous" else ""),
            )
            trace.hop(
                SURFACE,
                AGENT,
                "user approved; Checkout + Payment Mandates signed",
            )
            if verbose:
                for label, token in (
                    ("Checkout Mandate", signed.checkout_mandate),
                    ("Payment Mandate", signed.payment_mandate),
                ):
                    for payload in peek_mandate_payloads(token):
                        trace.artifact(f"{label} · {payload['vct']}", payload)

        elif kind == "checkout_mandate_bound":
            trace.note(
                AGENT,
                "signed a closed Checkout Mandate with its own key, "
                "key-bound to the merchant's challenge",
            )
            if verbose:
                trace.token("Checkout Mandate chain", data["presentation"])

        elif kind == "payment_mandate_bound":
            trace.note(
                AGENT,
                "signed a closed Payment Mandate, key-bound to the "
                "credentials provider's challenge",
            )
            if verbose:
                for payload in peek_mandate_payloads(data["presentation"]):
                    trace.artifact(f"Payment Mandate · {payload['vct']}", payload)

        elif kind == "credential":
            response = data["response"]
            trace.hop(AGENT, PROVIDER, "present Payment Mandate")
            if response.accepted:
                trace.check(True, "constraints satisfied — scoped credential issued")
                trace.hop(
                    PROVIDER, AGENT, "payment credential (valid for this cart only)"
                )
            else:
                trace.check(False, f"{response.error}: {response.error_description}")
                trace.rejected(
                    f"{PROVIDER} refused to release a credential",
                    response.violations,
                )

        elif kind == "checkout_completed":
            result = data["result"]
            trace.hop(AGENT, MERCHANT, "present Checkout Mandate + payment credential")
            if result.accepted:
                trace.check(True, "Checkout Mandate verified against the signed cart")
                trace.hop(MERCHANT, PROCESSOR, "authorise with the scoped credential")
                trace.check(True, "processor re-verified the user's Payment Mandate")
                trace.hop(PROCESSOR, MERCHANT, "signed Payment Receipt")
                trace.hop(MERCHANT, AGENT, "signed Checkout Receipt")
            else:
                trace.check(False, f"{result.error}: {result.error_description}")
                trace.rejected(
                    f"{MERCHANT} refused to complete the checkout", result.violations
                )

        elif kind == "planned" and verbose:
            plan = data["plan"]
            trace.note(
                AGENT,
                f"cheapest compliant cart: {plan.merchant_id} · "
                f"{', '.join(i.sku for i in plan.items)} · {money(plan.total)}",
            )

    return narrate
