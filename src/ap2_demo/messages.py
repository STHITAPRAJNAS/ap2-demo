"""Wire messages exchanged between the roles.

AP2 secures *what is signed*; it deliberately leaves the surrounding commerce
API — catalog calls, checkout creation, credential exchange — to the commerce
protocol (UCP, A2A, or in this case plain JSON over HTTP). These models are that
surrounding API, and they are shared by the in-process and HTTP transports so a
scenario reads identically either way.
"""

from __future__ import annotations

from typing import Any, Literal

from ap2.sdk.generated.types.merchant import Merchant
from pydantic import BaseModel, Field

# ── Trusted Surface ──────────────────────────────────────────────────────────


class ConsentRow(BaseModel):
    label: str
    value: str


class ConsentScreen(BaseModel):
    """Literally what the user is shown before anything gets signed.

    AP2 makes the Trusted Surface the sole source of user authorisation, so the
    fidelity of this screen to the mandate underneath it *is* the security
    property. Rendering a friendly summary that omits the real amount would be
    a protocol violation, not a UX choice.
    """

    title: str
    mode: Literal["direct", "autonomous"]
    rows: list[ConsentRow]


class DirectApprovalRequest(BaseModel):
    """Human-present: sign these two closed mandates for one specific cart."""

    checkout_mandate: dict[str, Any]
    payment_mandate: dict[str, Any]
    screen: ConsentScreen


class AutonomousApprovalRequest(BaseModel):
    """Human-not-present: sign these two open mandates full of constraints."""

    open_checkout_mandate: dict[str, Any]
    open_payment_mandate: dict[str, Any]
    screen: ConsentScreen


class SignedMandates(BaseModel):
    checkout_mandate: str
    payment_mandate: str
    #: Digest of the open Checkout Mandate, set only in the autonomous flow.
    #: The surface computes it so it can pin the payment mandate to it itself.
    open_checkout_hash: str | None = None


# ── Catalog ──────────────────────────────────────────────────────────────────


class ProductView(BaseModel):
    sku: str
    title: str
    price: int = Field(description="ISO 4217 minor units")
    currency: str = "USD"
    merchant_id: str
    merchant_name: str
    on_sale: bool


class CartItem(BaseModel):
    sku: str
    quantity: int = 1


# ── Merchant: checkout ───────────────────────────────────────────────────────


class CreateCheckoutRequest(BaseModel):
    merchant_id: str
    items: list[CartItem]


class CheckoutLine(BaseModel):
    line_id: str
    sku: str
    title: str
    quantity: int
    unit_price: int
    total: int


class CheckoutSession(BaseModel):
    """The merchant's signed cart plus the challenge it wants bound into the mandate."""

    checkout_id: str
    checkout_jwt: str
    checkout_hash: str
    merchant: Merchant
    line_items: list[CheckoutLine]
    total_amount: int
    currency: str
    #: Single-use nonce the closed Checkout Mandate's KB-JWT must carry.
    mandate_challenge: str
    audience: str


class CompleteCheckoutRequest(BaseModel):
    checkout_id: str
    #: Compact SD-JWT: one token when human-present, an ``open~~closed`` chain
    #: when the agent acted autonomously.
    checkout_mandate: str
    #: The scoped credential minted by the Credentials Provider.
    payment_credential: str
    #: Digest of the open Checkout Mandate, when one is in play.
    open_checkout_hash: str | None = None


class CheckoutResult(BaseModel):
    accepted: bool
    #: Which role refused, when one did. Observed, not assumed — the demo's
    #: attack table reports this rather than what it expected to happen.
    refused_by: str | None = None
    #: Merchant-signed Checkout Receipt, present on success *and* on failure —
    #: AP2 requires a receipt either way so the outcome is non-repudiable.
    receipt_jwt: str
    order_id: str | None = None
    payment_receipt_jwt: str | None = None
    error: str | None = None
    error_description: str | None = None
    violations: list[str] = Field(default_factory=list)


# ── Credentials Provider ─────────────────────────────────────────────────────


class InstrumentView(BaseModel):
    id: str
    type: str
    description: str
    network: str | None = None
    last_four: str | None = None


class CredentialChallenge(BaseModel):
    nonce: str
    audience: str


class CredentialRequest(BaseModel):
    payment_mandate: str
    checkout_hash: str
    open_checkout_hash: str | None = None
    #: Echo of the nonce from :class:`CredentialChallenge`. Required whenever
    #: the agent signed the closed mandate itself.
    challenge: str | None = None


class CredentialResponse(BaseModel):
    accepted: bool
    refused_by: str | None = None
    #: A CP-signed JWT scoped to exactly one checkout, carrying the closed
    #: Payment Mandate inside it so the processor can re-verify it downstream.
    payment_credential: str | None = None
    error: str | None = None
    error_description: str | None = None
    violations: list[str] = Field(default_factory=list)


# ── Merchant Payment Processor ───────────────────────────────────────────────


class PaymentRequest(BaseModel):
    payment_credential: str
    checkout_hash: str
    open_checkout_hash: str | None = None
    amount: int
    currency: str


class PaymentResult(BaseModel):
    accepted: bool
    refused_by: str | None = None
    #: MPP-signed Payment Receipt, issued for both outcomes.
    receipt_jwt: str
    payment_id: str | None = None
    psp_confirmation_id: str | None = None
    error: str | None = None
    error_description: str | None = None
    violations: list[str] = Field(default_factory=list)
