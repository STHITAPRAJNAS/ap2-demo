"""Receipt verification — the part that matters months after the purchase.

AP2's payoff is not that the purchase happened; it is that afterwards there
exists a set of signed documents which, taken together, say who authorised what.
A dispute is resolved by re-deriving the hashes below, offline, from evidence
each party kept independently.
"""

from __future__ import annotations

import json

from ap2.sdk.jwt_helper import verify_jwt
from ap2.sdk.utils import b64url_decode

from ap2_demo import trace
from ap2_demo.config import ROLES, Role
from ap2_demo.keys import TrustStore
from ap2_demo.protocol import receipt_reference


def verify_receipts(trust_store: TrustStore, outcome) -> None:
    """Check both receipts and prove they bind to the mandates that were sent."""
    trace.phase("Evidence")

    expected = (
        receipt_reference(outcome.checkout_mandate)
        if outcome.checkout_mandate
        else None
    )
    checkout = _verified(
        trust_store, ROLES[Role.MERCHANT].kid, outcome.checkout_receipt_jwt
    )
    if checkout:
        trace.artifact("Checkout Receipt (merchant-signed)", checkout, style="green")
        trace.check(
            checkout.get("reference") == expected,
            "receipt reference is the hash of the Checkout Mandate the merchant was shown",
        )

    payment_expected = (
        receipt_reference(outcome.payment_mandate) if outcome.payment_mandate else None
    )
    payment = _verified(
        trust_store, ROLES[Role.PAYMENT_PROCESSOR].kid, outcome.payment_receipt_jwt
    )
    if payment:
        trace.artifact("Payment Receipt (processor-signed)", payment, style="green")
        trace.check(
            payment.get("reference") == payment_expected,
            "receipt reference is the hash of the Payment Mandate the processor verified",
        )


def _verified(
    trust_store: TrustStore, kid: str, receipt_jwt: str | None
) -> dict | None:
    if not receipt_jwt:
        return None
    header = json.loads(b64url_decode(receipt_jwt.split(".")[0]))
    if header.get("kid") != kid:
        trace.check(False, f"receipt signed by unexpected key {header.get('kid')!r}")
        return None
    try:
        return verify_jwt(receipt_jwt, trust_store.get(kid))
    except Exception as exc:
        trace.check(False, f"receipt signature invalid: {exc}")
        return None
