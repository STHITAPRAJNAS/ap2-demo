"""Merchant — owns the cart, and is the party the Checkout Mandate convinces.

The merchant's job in AP2 is narrow and important: it signs the Checkout so the
cart contents are provably its own, and it refuses to complete that checkout
until an agent shows cryptographic proof that a human authorised *this* cart.

Spec §Verification → Merchant is implemented in :func:`complete_checkout`.
"""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from typing import Protocol

from ap2.sdk.generated.checkout_receipt import CheckoutReceipt
from ap2.sdk.generated.types.checkout import Checkout
from ap2.sdk.jwt_helper import create_jwt
from ap2.sdk.receipt_wrapper import ReceiptClient
from jwcrypto.jwk import JWK

from ap2_demo.catalog import MERCHANTS, Catalog
from ap2_demo.config import AUD_MERCHANT
from ap2_demo.keys import TrustStore
from ap2_demo.messages import (
    CheckoutLine,
    CheckoutResult,
    CheckoutSession,
    CompleteCheckoutRequest,
    CreateCheckoutRequest,
    PaymentRequest,
    PaymentResult,
    ProductView,
)
from ap2_demo.protocol import (
    NonceStore,
    ReplayError,
    build_checkout,
    checkout_hash,
    checkout_total,
    make_line_item,
    receipt_reference,
    sign_checkout,
)
from ap2_demo.verification import (
    ERR_INVALID_CREDENTIAL,
    ERR_INVALID_MANDATE,
    MandateRejected,
    verify_checkout_mandate,
)


class PaymentProcessorPort(Protocol):
    """What the merchant needs from its payment processor."""

    def authorize(self, request: PaymentRequest) -> PaymentResult: ...


@dataclass
class _Session:
    checkout: Checkout
    checkout_jwt: str
    checkout_hash: str
    nonce: str
    merchant_id: str
    completed: bool = False


@dataclass
class MerchantRole:
    signing_key: JWK
    kid: str
    issuer: str
    trust_store: TrustStore
    payment_processor: PaymentProcessorPort
    catalog: Catalog = field(default_factory=Catalog)
    nonces: NonceStore = field(default_factory=NonceStore)
    _sessions: dict[str, _Session] = field(default_factory=dict)
    _receipts: ReceiptClient = field(default_factory=ReceiptClient)
    _orders: dict[str, str] = field(default_factory=dict)

    # ── Commerce surface (outside AP2's scope, but needed to have a demo) ────

    def products(
        self, *, merchant_id: str | None = None, on_sale_only: bool = False
    ) -> list[ProductView]:
        return [
            ProductView(
                sku=p.sku,
                title=p.title,
                price=p.price,
                merchant_id=p.merchant_id,
                merchant_name=p.merchant.name,
                on_sale=p.on_sale,
            )
            for p in self.catalog.search(
                merchant_id=merchant_id, on_sale_only=on_sale_only
            )
        ]

    def create_checkout(self, request: CreateCheckoutRequest) -> CheckoutSession:
        """Build and sign a Checkout, and issue the challenge to bind against.

        The nonce returned here is what makes the agent's later proof fresh: a
        Key Binding JWT for a *different* checkout carries a different nonce and
        will not verify.
        """
        merchant = MERCHANTS[request.merchant_id]
        line_items = []
        for index, item in enumerate(request.items, start=1):
            product = self.catalog.find(item.sku, request.merchant_id)
            if not product.on_sale:
                raise ValueError(f"{product.sku} is not on sale yet")
            line_items.append(
                make_line_item(
                    sku=product.sku,
                    title=product.title,
                    unit_price=product.price,
                    quantity=item.quantity,
                    line_id=f"line_{index}",
                )
            )

        checkout = build_checkout(merchant=merchant, line_items=line_items)
        checkout_jwt = sign_checkout(checkout, self.signing_key, self.kid)
        digest = checkout_hash(checkout_jwt)
        nonce = self.nonces.issue()
        self._sessions[checkout.id] = _Session(
            checkout=checkout,
            checkout_jwt=checkout_jwt,
            checkout_hash=digest,
            nonce=nonce,
            merchant_id=request.merchant_id,
        )
        return CheckoutSession(
            checkout_id=checkout.id,
            checkout_jwt=checkout_jwt,
            checkout_hash=digest,
            merchant=merchant,
            line_items=[
                CheckoutLine(
                    line_id=li.id,
                    sku=li.item.id,
                    title=li.item.title,
                    quantity=li.quantity,
                    unit_price=li.item.price,
                    total=li.item.price * li.quantity,
                )
                for li in checkout.line_items
            ],
            total_amount=checkout_total(checkout),
            currency=checkout.currency,
            mandate_challenge=nonce,
            audience=AUD_MERCHANT,
        )

    # ── AP2 surface ─────────────────────────────────────────────────────────

    def complete_checkout(self, request: CompleteCheckoutRequest) -> CheckoutResult:
        session = self._sessions.get(request.checkout_id)
        if session is None:
            return self._error_receipt(
                reference="",
                code=ERR_INVALID_MANDATE,
                description=f"unknown checkout {request.checkout_id!r}",
            )
        if session.completed:
            # Replaying a mandate against an already-settled cart is the
            # cheapest double-spend there is; the session state is what stops it.
            return self._error_receipt(
                reference=_safe_reference(request.checkout_mandate),
                code=ERR_INVALID_MANDATE,
                description=f"checkout {request.checkout_id!r} is already complete",
            )

        try:
            self.nonces.consume(session.nonce)
        except ReplayError as exc:
            return self._error_receipt(
                reference=_safe_reference(request.checkout_mandate),
                code=ERR_INVALID_CREDENTIAL,
                description=str(exc),
            )

        try:
            verified = verify_checkout_mandate(
                request.checkout_mandate,
                self.trust_store,
                expected_aud=AUD_MERCHANT,
                expected_nonce=session.nonce,
                expected_checkout_hash=session.checkout_hash,
                checkout_jwt=session.checkout_jwt,
            )
        except MandateRejected as exc:
            return self._error_receipt(
                reference=_safe_reference(request.checkout_mandate),
                code=exc.code,
                description=exc.description,
                violations=exc.violations,
            )

        # Dispute-time rule, applied up front: recompute the hash of whatever
        # Checkout JWT the mandate actually carries rather than trusting the
        # ``checkout_hash`` claim beside it.
        embedded = verified.closed.checkout_jwt
        if (
            embedded is not None
            and checkout_hash(embedded) != verified.closed.checkout_hash
        ):
            return self._error_receipt(
                reference=receipt_reference(request.checkout_mandate),
                code=ERR_INVALID_MANDATE,
                description="checkout_hash does not match the embedded checkout_jwt",
            )

        payment = self.payment_processor.authorize(
            PaymentRequest(
                payment_credential=request.payment_credential,
                checkout_hash=session.checkout_hash,
                open_checkout_hash=request.open_checkout_hash,
                amount=checkout_total(session.checkout),
                currency=session.checkout.currency,
            )
        )
        reference = receipt_reference(request.checkout_mandate)
        if not payment.accepted:
            return self._error_receipt(
                reference=reference,
                code=payment.error or ERR_INVALID_MANDATE,
                description=payment.error_description or "payment declined",
                violations=payment.violations,
                payment_receipt_jwt=payment.receipt_jwt,
                refused_by=payment.refused_by or "Merchant Payment Processor",
            )

        session.completed = True
        order_id = f"order_{uuid.uuid4().hex[:12]}"
        self._orders[order_id] = session.checkout.id
        receipt = self._receipts.create_checkout_receipt(
            merchant=self.issuer, reference=reference, order_id=order_id
        )
        return CheckoutResult(
            accepted=True,
            receipt_jwt=self._sign_receipt(receipt),
            order_id=order_id,
            payment_receipt_jwt=payment.receipt_jwt,
        )

    # ── internals ────────────────────────────────────────────────────────────

    def _sign_receipt(self, receipt: CheckoutReceipt) -> str:
        return create_jwt(
            {"alg": "ES256", "typ": "JWT", "kid": self.kid},
            receipt.model_dump(mode="json", exclude_none=True),
            self.signing_key,
        )

    def _error_receipt(
        self,
        *,
        reference: str,
        code: str,
        description: str,
        violations: list[str] | None = None,
        payment_receipt_jwt: str | None = None,
        refused_by: str = "Merchant",
    ) -> CheckoutResult:
        receipt = CheckoutReceipt.model_validate(
            {
                "status": "Error",
                "iss": self.issuer,
                "iat": int(time.time()),
                "reference": reference,
                "error": code,
                "error_description": description,
            }
        )
        return CheckoutResult(
            accepted=False,
            refused_by=refused_by,
            receipt_jwt=self._sign_receipt(receipt),
            error=code,
            error_description=description,
            violations=violations or [],
            payment_receipt_jwt=payment_receipt_jwt,
        )


def _safe_reference(token: str) -> str:
    """Best-effort receipt reference for a mandate that may not even parse."""
    try:
        return receipt_reference(token)
    except Exception:
        return ""
