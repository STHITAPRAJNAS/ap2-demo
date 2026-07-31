"""Shopping Agent — the role AP2 assumes is compromised.

Every other role in this repo verifies something. The agent verifies nothing:
it discovers products, assembles carts, asks the Trusted Surface for signatures,
and carries mandates between parties. AP2's design assumption is that this
component is non-deterministic and therefore untrustworthy — *"the Agent itself
is a potential attacker"* (spec §Agentic vs Non-Agentic).

So the methods below are deliberately factored as separable steps. A well-behaved
run and a malicious one call the *same* code with different arguments; what
differs is only whether the verifiers accept the result. ``scenarios/attacks.py``
exploits exactly that.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass, field

from ap2.sdk.generated.checkout_mandate import CheckoutMandate
from ap2.sdk.generated.open_checkout_mandate import (
    AllowedMerchants,
    LineItemRequirements,
    LineItems,
    OpenCheckoutMandate,
)
from ap2.sdk.generated.open_checkout_mandate import (
    Item as MandateItem,
)
from ap2.sdk.generated.open_payment_mandate import (
    AgentRecurrence,
    AllowedPayees,
    AllowedPaymentInstruments,
    AmountRange,
    Budget,
    Frequency,
    OpenPaymentMandate,
)
from ap2.sdk.generated.payment_mandate import PaymentMandate
from ap2.sdk.generated.types.amount import Amount
from ap2.sdk.generated.types.merchant import Merchant
from ap2.sdk.generated.types.payment_instrument import PaymentInstrument
from jwcrypto.jwk import JWK

from ap2_demo.catalog import MERCHANTS
from ap2_demo.config import AUD_CREDENTIALS_PROVIDER, AUD_MERCHANT
from ap2_demo.intent import ShoppingIntent
from ap2_demo.keys import cnf_claim
from ap2_demo.messages import (
    AutonomousApprovalRequest,
    CartItem,
    CheckoutResult,
    CheckoutSession,
    CompleteCheckoutRequest,
    ConsentRow,
    ConsentScreen,
    CreateCheckoutRequest,
    CredentialRequest,
    CredentialResponse,
    DirectApprovalRequest,
    InstrumentView,
    ProductView,
)
from ap2_demo.ports import CredentialsProviderPort, MerchantPort, TrustedSurfacePort
from ap2_demo.protocol import MANDATE_CLIENT, money

#: Emitted so a scenario can narrate what the agent is doing without the agent
#: itself knowing anything about terminals.
EventFn = Callable[[str, dict], None]


class NoViableCart(Exception):
    """No combination of on-sale products satisfies the user's requirements."""


@dataclass
class Authorization:
    """The user-signed open mandates the agent will act under, plus context."""

    intent: ShoppingIntent
    open_checkout_mandate: str
    open_payment_mandate: str
    open_checkout_hash: str
    instrument: InstrumentView


@dataclass
class Plan:
    merchant_id: str
    items: list[CartItem]
    total: int


@dataclass
class PurchaseOutcome:
    accepted: bool
    mode: str
    #: Which role refused, when one did — reported by the verifier itself.
    refused_by: str | None = None
    session: CheckoutSession | None = None
    checkout_mandate: str | None = None
    payment_mandate: str | None = None
    order_id: str | None = None
    checkout_receipt_jwt: str | None = None
    payment_receipt_jwt: str | None = None
    error: str | None = None
    error_description: str | None = None
    violations: list[str] = field(default_factory=list)

    @classmethod
    def from_result(cls, mode: str, result: CheckoutResult, **extra) -> PurchaseOutcome:
        return cls(
            accepted=result.accepted,
            mode=mode,
            refused_by=result.refused_by,
            order_id=result.order_id,
            checkout_receipt_jwt=result.receipt_jwt,
            payment_receipt_jwt=result.payment_receipt_jwt,
            error=result.error,
            error_description=result.error_description,
            violations=result.violations,
            **extra,
        )


@dataclass
class ShoppingAgent:
    signing_key: JWK
    merchant: MerchantPort
    credentials_provider: CredentialsProviderPort
    trusted_surface: TrustedSurfacePort
    on_event: EventFn = lambda _kind, _data: None

    # ── Discovery ────────────────────────────────────────────────────────────

    def browse(
        self, *, merchant_id: str | None = None, on_sale_only: bool = False
    ) -> list[ProductView]:
        products = self.merchant.products(
            merchant_id=merchant_id, on_sale_only=on_sale_only
        )
        self.on_event("browse", {"count": len(products)})
        return products

    def instrument(self, instrument_id: str | None = None) -> InstrumentView:
        instruments = self.credentials_provider.list_instruments()
        if instrument_id is None:
            return instruments[0]
        for candidate in instruments:
            if candidate.id == instrument_id:
                return candidate
        raise KeyError(f"no enrolled instrument {instrument_id!r}")

    # ── Human present ────────────────────────────────────────────────────────

    def buy_now(
        self,
        *,
        merchant_id: str,
        items: list[CartItem],
        instrument_id: str | None = None,
    ) -> PurchaseOutcome:
        """The user is watching. They approve this exact cart, and it settles."""
        session = self.merchant.create_checkout(
            CreateCheckoutRequest(merchant_id=merchant_id, items=items)
        )
        self.on_event("checkout_created", {"session": session})
        instrument = self.instrument(instrument_id)

        screen = _direct_screen(session, instrument)
        self.on_event("consent_requested", {"screen": screen})
        signed = self.trusted_surface.approve_direct(
            DirectApprovalRequest(
                checkout_mandate=CheckoutMandate(
                    checkout_jwt=session.checkout_jwt,
                    checkout_hash=session.checkout_hash,
                ).model_dump(exclude_none=True),
                payment_mandate=PaymentMandate(
                    transaction_id=session.checkout_hash,
                    payee=session.merchant,
                    payment_amount=Amount(
                        amount=session.total_amount, currency=session.currency
                    ),
                    payment_instrument=_instrument_of(instrument),
                ).model_dump(exclude_none=True),
                screen=screen,
            )
        )
        self.on_event("mandates_signed", {"signed": signed, "mode": "direct"})

        credential = self.credentials_provider.issue_credential(
            CredentialRequest(
                payment_mandate=signed.payment_mandate,
                checkout_hash=session.checkout_hash,
            )
        )
        self.on_event("credential", {"response": credential})
        if not credential.accepted:
            return _declined("human_present", session, credential, signed)

        result = self.merchant.complete_checkout(
            CompleteCheckoutRequest(
                checkout_id=session.checkout_id,
                checkout_mandate=signed.checkout_mandate,
                payment_credential=credential.payment_credential,
            )
        )
        self.on_event("checkout_completed", {"result": result})
        return PurchaseOutcome.from_result(
            "human_present",
            result,
            session=session,
            checkout_mandate=signed.checkout_mandate,
            payment_mandate=signed.payment_mandate,
        )

    # ── Human not present ────────────────────────────────────────────────────

    def request_authorization(self, intent: ShoppingIntent) -> Authorization:
        """Phase 1a: get open mandates signed while the user is still here."""
        catalog = {p.sku: p for p in self.merchant.products()}
        intent.sku_titles = {
            sku: catalog[sku].title for sku in intent.all_skus if sku in catalog
        }
        instrument = self.instrument(intent.instrument_id)
        cnf = cnf_claim(self.signing_key)

        open_checkout = OpenCheckoutMandate(
            constraints=[
                LineItems(
                    items=[
                        LineItemRequirements(
                            id=requirement.id,
                            acceptable_items=[
                                MandateItem(
                                    id=sku, title=intent.sku_titles.get(sku, sku)
                                )
                                for sku in requirement.acceptable_skus
                            ],
                            quantity=requirement.quantity,
                        )
                        for requirement in intent.requirements
                    ]
                ),
                AllowedMerchants(
                    allowed=[MERCHANTS[m] for m in intent.allowed_merchant_ids]
                ),
            ],
            cnf=cnf,
            exp=_expiry(intent.ttl_seconds),
        )

        payment_constraints = [
            AmountRange(currency=intent.currency, max=intent.max_total),
            AllowedPayees(allowed=[MERCHANTS[m] for m in intent.allowed_merchant_ids]),
            AllowedPaymentInstruments(allowed=[_instrument_of(instrument)]),
        ]
        if intent.recurrence:
            frequency, occurrences, budget = intent.recurrence
            payment_constraints.append(
                AgentRecurrence(
                    frequency=Frequency(frequency), max_occurrences=occurrences
                )
            )
            payment_constraints.append(Budget(max=budget, currency=intent.currency))

        open_payment = OpenPaymentMandate(
            constraints=payment_constraints, cnf=cnf, exp=_expiry(intent.ttl_seconds)
        )

        screen = _autonomous_screen(intent, instrument)
        self.on_event("consent_requested", {"screen": screen})
        signed = self.trusted_surface.approve_autonomous(
            AutonomousApprovalRequest(
                open_checkout_mandate=open_checkout.model_dump(exclude_none=True),
                open_payment_mandate=open_payment.model_dump(exclude_none=True),
                screen=screen,
            )
        )
        self.on_event("mandates_signed", {"signed": signed, "mode": "autonomous"})
        return Authorization(
            intent=intent,
            open_checkout_mandate=signed.checkout_mandate,
            open_payment_mandate=signed.payment_mandate,
            open_checkout_hash=signed.open_checkout_hash,
            instrument=instrument,
        )

    def plan(self, intent: ShoppingIntent) -> Plan:
        """Pick the cheapest single-merchant cart that satisfies the intent.

        A checkout belongs to one merchant, so each allowed merchant is costed
        independently and the cheapest complete basket wins.
        """
        available = self.merchant.products(on_sale_only=True)
        best: Plan | None = None
        for merchant_id in intent.allowed_merchant_ids:
            stock = {p.sku: p for p in available if p.merchant_id == merchant_id}
            items: list[CartItem] = []
            total = 0
            for requirement in intent.requirements:
                options = [
                    stock[sku] for sku in requirement.acceptable_skus if sku in stock
                ]
                if not options:
                    items = []
                    break
                cheapest = min(options, key=lambda p: p.price)
                items.append(CartItem(sku=cheapest.sku, quantity=requirement.quantity))
                total += cheapest.price * requirement.quantity
            if items and (best is None or total < best.total):
                best = Plan(merchant_id=merchant_id, items=items, total=total)

        if best is None:
            raise NoViableCart(
                "nothing on sale satisfies the requirements at an allowed merchant"
            )
        self.on_event("planned", {"plan": best})
        return best

    def fulfil(self, authorization: Authorization) -> PurchaseOutcome:
        """Phase 2: buy, with nobody watching, inside the signed limits."""
        plan = self.plan(authorization.intent)
        if plan.total > authorization.intent.max_total:
            # A well-behaved agent stops here. Nothing forces it to — the
            # credentials provider would refuse the mandate anyway.
            raise NoViableCart(
                f"cheapest viable cart is {money(plan.total)}, over the "
                f"{money(authorization.intent.max_total)} the user authorised"
            )
        session = self.open_checkout(plan.merchant_id, plan.items)
        checkout_mandate = self.bind_checkout_mandate(authorization, session)
        payment_mandate, challenge = self.bind_payment_mandate(
            authorization,
            session,
            amount=session.total_amount,
            payee=session.merchant,
        )
        return self.settle(
            authorization,
            session,
            checkout_mandate=checkout_mandate,
            payment_mandate=payment_mandate,
            challenge=challenge,
        )

    # ── Steps, exposed so misbehaviour is expressible ───────────────────────

    def open_checkout(self, merchant_id: str, items: list[CartItem]) -> CheckoutSession:
        session = self.merchant.create_checkout(
            CreateCheckoutRequest(merchant_id=merchant_id, items=items)
        )
        self.on_event("checkout_created", {"session": session})
        return session

    def bind_checkout_mandate(
        self, authorization: Authorization, session: CheckoutSession
    ) -> str:
        """Sign a closed Checkout Mandate with the *agent's* key.

        This is the human-not-present substitution: instead of the user signing
        the cart, the agent proves possession of the key the user endorsed in
        the open mandate's ``cnf`` claim, and binds that proof to this
        merchant's challenge. The merchant receives both mandates and checks
        that the closed one stays inside the open one's constraints.
        """
        presentation = MANDATE_CLIENT.present(
            holder_key=self.signing_key,
            mandate_token=authorization.open_checkout_mandate,
            payloads=[
                CheckoutMandate(
                    checkout_jwt=session.checkout_jwt,
                    checkout_hash=session.checkout_hash,
                )
            ],
            aud=AUD_MERCHANT,
            nonce=session.mandate_challenge,
        )
        self.on_event("checkout_mandate_bound", {"presentation": presentation})
        return presentation

    def bind_payment_mandate(
        self,
        authorization: Authorization,
        session: CheckoutSession,
        *,
        amount: int,
        payee: Merchant,
        instrument: InstrumentView | None = None,
        transaction_id: str | None = None,
    ) -> tuple[str, str]:
        """Sign a closed Payment Mandate and bind it to the CP's challenge."""
        challenge = self.credentials_provider.challenge()
        presentation = MANDATE_CLIENT.present(
            holder_key=self.signing_key,
            mandate_token=authorization.open_payment_mandate,
            payloads=[
                PaymentMandate(
                    transaction_id=transaction_id or session.checkout_hash,
                    payee=payee,
                    payment_amount=Amount(amount=amount, currency=session.currency),
                    payment_instrument=_instrument_of(
                        instrument or authorization.instrument
                    ),
                )
            ],
            aud=AUD_CREDENTIALS_PROVIDER,
            nonce=challenge.nonce,
        )
        self.on_event("payment_mandate_bound", {"presentation": presentation})
        return presentation, challenge.nonce

    def settle(
        self,
        authorization: Authorization,
        session: CheckoutSession,
        *,
        checkout_mandate: str,
        payment_mandate: str,
        challenge: str,
    ) -> PurchaseOutcome:
        credential = self.credentials_provider.issue_credential(
            CredentialRequest(
                payment_mandate=payment_mandate,
                checkout_hash=session.checkout_hash,
                open_checkout_hash=authorization.open_checkout_hash,
                challenge=challenge,
            )
        )
        self.on_event("credential", {"response": credential})
        if not credential.accepted:
            return PurchaseOutcome(
                accepted=False,
                mode="autonomous",
                refused_by=credential.refused_by,
                session=session,
                checkout_mandate=checkout_mandate,
                payment_mandate=payment_mandate,
                error=credential.error,
                error_description=credential.error_description,
                violations=credential.violations,
            )

        result = self.merchant.complete_checkout(
            CompleteCheckoutRequest(
                checkout_id=session.checkout_id,
                checkout_mandate=checkout_mandate,
                payment_credential=credential.payment_credential,
                open_checkout_hash=authorization.open_checkout_hash,
            )
        )
        self.on_event("checkout_completed", {"result": result})
        return PurchaseOutcome.from_result(
            "autonomous",
            result,
            session=session,
            checkout_mandate=checkout_mandate,
            payment_mandate=payment_mandate,
        )


# ── helpers ──────────────────────────────────────────────────────────────────


def _instrument_of(view: InstrumentView) -> PaymentInstrument:
    return PaymentInstrument(id=view.id, type=view.type, description=view.description)


def _expiry(ttl_seconds: int) -> int:
    return int(time.time()) + ttl_seconds


def _direct_screen(
    session: CheckoutSession, instrument: InstrumentView
) -> ConsentScreen:
    rows = [ConsentRow(label="Merchant", value=session.merchant.name)]
    rows += [
        ConsentRow(
            label=f"{line.quantity} × {line.title}",
            value=money(line.total, session.currency),
        )
        for line in session.line_items
    ]
    rows.append(
        ConsentRow(label="Total", value=money(session.total_amount, session.currency))
    )
    rows.append(ConsentRow(label="Pay with", value=instrument.description))
    return ConsentScreen(title="Confirm your purchase", mode="direct", rows=rows)


def _autonomous_screen(
    intent: ShoppingIntent, instrument: InstrumentView
) -> ConsentScreen:
    rows = [ConsentRow(label="Task", value=intent.description)]
    for requirement in intent.requirements:
        options = " or ".join(
            intent.sku_titles.get(sku, sku) for sku in requirement.acceptable_skus
        )
        rows.append(ConsentRow(label=f"{requirement.quantity} × any of", value=options))
    rows.append(
        ConsentRow(
            label="Only from",
            value=", ".join(MERCHANTS[m].name for m in intent.allowed_merchant_ids),
        )
    )
    rows.append(
        ConsentRow(
            label="Spend at most", value=money(intent.max_total, intent.currency)
        )
    )
    rows.append(ConsentRow(label="Pay with", value=instrument.description))
    rows.append(
        ConsentRow(
            label="Authority expires in", value=f"{intent.ttl_seconds // 60} min"
        )
    )
    return ConsentScreen(
        title="Let your agent buy this without you", mode="autonomous", rows=rows
    )


def _declined(
    mode: str,
    session: CheckoutSession,
    credential: CredentialResponse,
    signed,
) -> PurchaseOutcome:
    return PurchaseOutcome(
        accepted=False,
        mode=mode,
        refused_by=credential.refused_by,
        session=session,
        checkout_mandate=signed.checkout_mandate,
        payment_mandate=signed.payment_mandate,
        error=credential.error,
        error_description=credential.error_description,
        violations=credential.violations,
    )
