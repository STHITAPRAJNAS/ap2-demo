"""Trusted Surface — the only role AP2 forbids from being agentic.

Everything an agent is allowed to spend rests on this component: it is the piece
of software that shows the user what they are about to authorise and then signs
it. AP2 spec §Agentic vs Non-Agentic: *"The following role MUST be non-agentic:
Trusted Surface"* — no LLM may sit between what the user sees and what is signed.

This demo implements the spec's **Trusted Agent Provider** model, where the agent
provider holds the signing key and verifiers trust that provider directly. The
alternative — a user-held credential presented over OpenID4VP with the mandate
content carried in ``transaction_data`` — replaces this class and nothing else.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass, field

from ap2.sdk.generated.checkout_mandate import CheckoutMandate
from ap2.sdk.generated.open_checkout_mandate import OpenCheckoutMandate
from ap2.sdk.generated.open_payment_mandate import (
    OpenPaymentMandate,
    PaymentReference,
)
from ap2.sdk.generated.payment_mandate import PaymentMandate
from jwcrypto.jwk import JWK

from ap2_demo.messages import (
    AutonomousApprovalRequest,
    ConsentScreen,
    DirectApprovalRequest,
    SignedMandates,
)
from ap2_demo.protocol import MANDATE_CLIENT, open_mandate_hash


class ConsentDenied(Exception):
    """The user declined at the Trusted Surface, so nothing was signed."""


#: A consent screen. Returning ``False`` means the user tapped "cancel".
ConsentFn = Callable[[ConsentScreen], bool]


def always_approve(_screen: ConsentScreen) -> bool:
    return True


def always_decline(_screen: ConsentScreen) -> bool:
    return False


@dataclass
class TrustedSurfaceRole:
    signing_key: JWK
    #: Identity a verifier will see; must resolve in their trust store.
    kid: str
    consent: ConsentFn = always_approve
    #: Authentication the surface performed, recorded into the Payment Mandate.
    authentication_method: str = "device_biometric"
    device_id: str = "device_pixel_demo_01"
    _screens: list[ConsentScreen] = field(default_factory=list)

    @property
    def screens(self) -> list[ConsentScreen]:
        """Consent screens shown so far — used by traces and tests."""
        return list(self._screens)

    # ── Human present ────────────────────────────────────────────────────────

    def approve_direct(self, request: DirectApprovalRequest) -> SignedMandates:
        """Sign *closed* mandates for a cart the user approved line by line.

        No ``cnf`` claim is attached: these mandates are already bound to one
        checkout, so there is no onward delegation for a holder key to guard.
        """
        checkout = CheckoutMandate.model_validate(request.checkout_mandate)
        payment = PaymentMandate.model_validate(request.payment_mandate)
        self._ask(request.screen)

        now = int(time.time())
        checkout = checkout.model_copy(update={"iat": checkout.iat or now})
        payment = payment.model_copy(
            update={"iat": payment.iat or now, "risk_data": self._risk_data()}
        )
        return SignedMandates(
            checkout_mandate=MANDATE_CLIENT.create(
                payloads=[checkout], issuer_key=self.signing_key
            ),
            payment_mandate=MANDATE_CLIENT.create(
                payloads=[payment], issuer_key=self.signing_key
            ),
        )

    # ── Human not present ────────────────────────────────────────────────────

    def approve_autonomous(self, request: AutonomousApprovalRequest) -> SignedMandates:
        """Sign *open* mandates: the limits the agent may act inside later.

        Two invariants the surface enforces rather than trusting the agent with:

        * every open mandate carries a ``cnf`` claim naming the agent's key —
          without it the mandate would be a bearer token;
        * the open Payment Mandate's ``payment.reference`` constraint is filled
          in here, from the hash of the open Checkout Mandate this surface just
          signed, so the pair is permanently linked. An agent that could set
          that value itself could pair the user's spending limit with somebody
          else's shopping list.
        """
        open_checkout = OpenCheckoutMandate.model_validate(
            request.open_checkout_mandate
        )
        open_payment = OpenPaymentMandate.model_validate(request.open_payment_mandate)
        for name, mandate in (("checkout", open_checkout), ("payment", open_payment)):
            if not mandate.cnf:
                raise ValueError(
                    f"open {name} mandate has no cnf claim; refusing to sign an "
                    "unbound authorisation"
                )
        self._ask(request.screen)

        checkout_token = MANDATE_CLIENT.create(
            payloads=[open_checkout], issuer_key=self.signing_key
        )
        checkout_digest = open_mandate_hash(checkout_token)

        linked = [
            c for c in open_payment.constraints if not isinstance(c, PaymentReference)
        ]
        linked.insert(0, PaymentReference(conditional_transaction_id=checkout_digest))
        open_payment = open_payment.model_copy(
            update={"constraints": linked, "risk_data": self._risk_data()}
        )

        return SignedMandates(
            checkout_mandate=checkout_token,
            payment_mandate=MANDATE_CLIENT.create(
                payloads=[open_payment], issuer_key=self.signing_key
            ),
            open_checkout_hash=checkout_digest,
        )

    # ── internals ────────────────────────────────────────────────────────────

    def _ask(self, screen: ConsentScreen) -> None:
        self._screens.append(screen)
        if not self.consent(screen):
            raise ConsentDenied(f"user declined: {screen.title}")

    def _risk_data(self) -> dict:
        return {
            "authentication_method": self.authentication_method,
            "device_id": self.device_id,
            "surface": "trusted_agent_provider",
            "collected_at": int(time.time()),
        }
