"""AP2 primitives this demo needs on top of the upstream SDK.

Nothing here re-implements the protocol. It is the small amount of glue every
AP2 deployment ends up writing: how a hash is taken, how a single-use challenge
is tracked, and how a Checkout object is turned into a merchant-signed JWT.
"""

from __future__ import annotations

import json
import secrets
import time
import uuid
from dataclasses import dataclass, field

from ap2.sdk.generated.types.checkout import Checkout, Status
from ap2.sdk.generated.types.item import Item
from ap2.sdk.generated.types.line_item import LineItem
from ap2.sdk.generated.types.link import Link
from ap2.sdk.generated.types.merchant import Merchant
from ap2.sdk.generated.types.total import Total
from ap2.sdk.jwt_helper import create_jwt, verify_jwt
from ap2.sdk.mandate import MandateClient
from ap2.sdk.utils import b64url_decode, compute_sha256_b64url
from jwcrypto.jwk import JWK

MANDATE_CLIENT = MandateClient()


# ── Hashes ───────────────────────────────────────────────────────────────────
# AP2 binds documents together by hash rather than by reference, so that a
# verifier can prove the binding offline, months later, during a dispute.


def checkout_hash(checkout_jwt: str) -> str:
    """``checkout_hash`` / ``transaction_id``: base64url SHA-256 of the JWT.

    Used twice: the Checkout Mandate commits to the merchant's Checkout JWT
    with it, and the Payment Mandate reuses the same digest as its
    ``transaction_id``. That single shared value is what stops an agent from
    getting a payment authorised for one cart and spending it on another.
    """
    return compute_sha256_b64url(checkout_jwt)


def open_mandate_hash(open_mandate_token: str) -> str:
    """Digest of an open mandate, over its issuer-signed JWT.

    Hashing the issuer JWT rather than the whole SD-JWT keeps the value stable
    no matter which selective disclosures the agent later chooses to reveal.
    This is the value that goes into the open Payment Mandate's
    ``payment.reference`` constraint to pin it to one open Checkout Mandate.
    """
    return compute_sha256_b64url(open_mandate_token.split("~", 1)[0])


def receipt_reference(presentation_token: str) -> str:
    """Digest of the *closed* mandate in a presentation, for receipt binding.

    Per the spec, a receipt's ``reference`` is a hash over the final SD-JWT in
    the chain, so it stays constant across delegation hops.
    """
    return compute_sha256_b64url(
        MANDATE_CLIENT.get_closed_mandate_jwt(presentation_token)
    )


# ── Challenges ───────────────────────────────────────────────────────────────


class ReplayError(Exception):
    """Raised when a challenge nonce is reused or was never issued."""


@dataclass
class NonceStore:
    """Single-use challenges issued by a verifier before it accepts a mandate.

    Key Binding JWTs carry ``aud`` and ``nonce``. The SDK checks that they match
    what the verifier expected; the verifier still has to guarantee that a given
    nonce is only ever accepted once, which is what this does.
    """

    ttl_seconds: int = 300
    _issued: dict[str, float] = field(default_factory=dict)
    _spent: set[str] = field(default_factory=set)

    def issue(self) -> str:
        nonce = secrets.token_hex(16)
        self._issued[nonce] = time.time()
        return nonce

    def consume(self, nonce: str) -> None:
        if nonce in self._spent:
            raise ReplayError(f"nonce {nonce!r} has already been used")
        issued_at = self._issued.pop(nonce, None)
        if issued_at is None:
            raise ReplayError(f"nonce {nonce!r} was never issued by this verifier")
        if time.time() - issued_at > self.ttl_seconds:
            raise ReplayError(f"nonce {nonce!r} expired")
        self._spent.add(nonce)


# ── Checkout construction ────────────────────────────────────────────────────


def build_checkout(
    *,
    merchant: Merchant,
    line_items: list[LineItem],
    currency: str = "USD",
    checkout_id: str | None = None,
    links: list[Link] | None = None,
) -> Checkout:
    """Assemble a UCP Checkout object with consistent totals."""
    subtotal = sum(li.item.price * li.quantity for li in line_items)
    return Checkout(
        id=checkout_id or f"chk_{uuid.uuid4().hex[:12]}",
        merchant=merchant,
        line_items=line_items,
        status=Status.incomplete,
        currency=currency,
        totals=[
            Total(type="subtotal", amount=subtotal),
            Total(type="total", amount=subtotal),
        ],
        links=links
        or [
            Link(type="terms_of_service", url=f"{merchant.website}/terms"),
            Link(type="privacy_policy", url=f"{merchant.website}/privacy"),
        ],
    )


def make_line_item(
    *, sku: str, title: str, unit_price: int, quantity: int = 1, line_id: str
) -> LineItem:
    """A UCP line item. Prices are ISO 4217 minor units (cents)."""
    total = unit_price * quantity
    return LineItem(
        id=line_id,
        item=Item(id=sku, title=title, price=unit_price),
        quantity=quantity,
        totals=[
            Total(type="subtotal", amount=total),
            Total(type="total", amount=total),
        ],
    )


def sign_checkout(checkout: Checkout, merchant_key: JWK, kid: str) -> str:
    """Merchant-sign a Checkout object into the ``checkout_jwt``.

    AP2 treats this JWT as opaque — it only ever hashes it. The merchant signs
    it so that at dispute time the cart contents are provably the merchant's
    own, not something the agent composed.
    """
    payload = json.loads(checkout.model_dump_json(exclude_none=True))
    return create_jwt({"alg": "ES256", "typ": "JWT", "kid": kid}, payload, merchant_key)


def read_checkout(checkout_jwt: str, merchant_public_key: JWK) -> Checkout:
    """Verify a Checkout JWT's merchant signature and parse it."""
    return Checkout.model_validate(verify_jwt(checkout_jwt, merchant_public_key))


def checkout_total(checkout: Checkout) -> int:
    for total in checkout.totals:
        if total.type == "total":
            return total.amount
    raise ValueError("checkout has no 'total' entry")


def peek_mandate_payloads(presentation: str) -> list[dict]:
    """Decode the mandate contents of a presentation **without verifying it**.

    Strictly for showing a human what is inside a token. Every role in this repo
    goes through :mod:`ap2_demo.verification` instead; a verifier that read
    claims this way would be trusting an attacker-supplied string.
    """
    payloads: list[dict] = []
    for segment in presentation.split("~~"):
        for disclosure in segment.split("~")[1:]:
            if not disclosure or disclosure.count(".") == 2:
                continue  # empty tail, or the key-binding JWT
            try:
                decoded = json.loads(b64url_decode(disclosure))
            except Exception:
                continue
            value = decoded[-1]
            if isinstance(value, dict) and "vct" in value:
                payloads.append(value)
    return payloads


def money(minor_units: int, currency: str = "USD") -> str:
    """Render minor units for humans: ``19900 -> '$199.00'``."""
    symbol = {"USD": "$", "EUR": "€", "GBP": "£"}.get(currency, f"{currency} ")
    return f"{symbol}{minor_units / 100:,.2f}"
