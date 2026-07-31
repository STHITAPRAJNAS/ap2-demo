"""What the user delegated, in a form that maps onto AP2 constraints.

An intent is deliberately *not* free text by the time it reaches the protocol.
"Grab me two GA tickets, Friday or Saturday, under $400 all in, from a seller I
trust" has to become a set of machine-checkable limits before anything is
signed, because those limits are what a merchant and a credentials provider will
independently evaluate months later without ever seeing the conversation.

Each field below turns into a specific AP2 constraint:

============================  ==================================================
``requirements``              ``checkout.line_items``
``allowed_merchant_ids``      ``checkout.allowed_merchants``
``max_total``                 ``payment.amount_range``
``allowed_merchant_ids``      ``payment.allowed_payees``
``instrument_id``             ``payment.allowed_payment_instruments``
``ttl_seconds``               the mandate ``exp`` claim
============================  ==================================================
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ap2_demo.config import DEFAULT_CURRENCY, OPEN_MANDATE_TTL_SECONDS


@dataclass
class LineRequirement:
    """One slot in the cart, and the SKUs that may legitimately fill it."""

    id: str
    acceptable_skus: list[str]
    quantity: int = 1


@dataclass
class ShoppingIntent:
    description: str
    requirements: list[LineRequirement]
    allowed_merchant_ids: list[str]
    #: Ceiling for the whole purchase, in ISO 4217 minor units.
    max_total: int
    currency: str = DEFAULT_CURRENCY
    instrument_id: str | None = None
    ttl_seconds: int = OPEN_MANDATE_TTL_SECONDS
    #: Optional recurring authorisation: ``("MONTHLY", occurrences, budget)``.
    recurrence: tuple[str, int, int] | None = None

    #: Populated by the agent once it has resolved SKUs against the catalog.
    sku_titles: dict[str, str] = field(default_factory=dict)

    @property
    def all_skus(self) -> list[str]:
        return [sku for req in self.requirements for sku in req.acceptable_skus]
