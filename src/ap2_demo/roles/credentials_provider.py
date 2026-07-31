"""Credentials Provider — holds the payment instruments, gates their use.

This is the role that decides whether an agent gets to spend. It never sees the
cart; it sees a Payment Mandate whose ``transaction_id`` is the digest of a
checkout, and a set of user-signed constraints. If the mandate satisfies them,
it mints a credential *scoped to that one checkout*.

Scoping is the whole trick. A conventional card number works anywhere for any
amount; the credential minted here is worth exactly one purchase, at one
merchant, for one amount, and the processor can prove that before it settles.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field

from ap2.sdk.generated.types.payment_instrument import PaymentInstrument
from ap2.sdk.jwt_helper import create_jwt
from jwcrypto.jwk import JWK

from ap2_demo.config import AUD_CREDENTIALS_PROVIDER, AUD_PAYMENT_PROCESSOR
from ap2_demo.keys import TrustStore
from ap2_demo.messages import (
    CredentialChallenge,
    CredentialRequest,
    CredentialResponse,
    InstrumentView,
)
from ap2_demo.protocol import NonceStore, ReplayError
from ap2_demo.verification import (
    ERR_INVALID_CREDENTIAL,
    MandateRejected,
    UsageLedger,
    verify_payment_mandate,
)

#: Instruments the demo user has enrolled. Two of them, deliberately: AP2 is
#: payment-method agnostic, and the ``type`` string is its extension point for
#: rails it has never heard of.
DEFAULT_INSTRUMENTS: list[PaymentInstrument] = [
    PaymentInstrument(id="pi_card_visa_4444", type="card", description="Visa ····4444"),
    PaymentInstrument(
        id="pi_bank_sepa_ada",
        type="bank_transfer",
        description="Ada's current account ····8812",
    ),
]

#: How long a scoped credential stays usable. Short, because it only has to
#: survive the merchant handing it to its processor.
CREDENTIAL_TTL_SECONDS = 300


@dataclass
class CredentialsProviderRole:
    signing_key: JWK
    kid: str
    issuer: str
    trust_store: TrustStore
    instruments: list[PaymentInstrument] = field(
        default_factory=lambda: list(DEFAULT_INSTRUMENTS)
    )
    nonces: NonceStore = field(default_factory=NonceStore)
    ledger: UsageLedger = field(default_factory=UsageLedger)
    #: Checkouts already credentialed. In the human-present flow there is no
    #: Key Binding nonce to burn, so this is what stops the same user-signed
    #: mandate being cashed twice.
    _spent_checkouts: set[str] = field(default_factory=set)

    def list_instruments(self) -> list[InstrumentView]:
        return [
            InstrumentView(
                id=i.id,
                type=i.type,
                description=i.description or i.id,
                network="visa" if i.type == "card" else None,
                last_four=(i.description or "")[-4:] if i.type == "card" else None,
            )
            for i in self.instruments
        ]

    def challenge(self) -> CredentialChallenge:
        """Issue the single-use nonce an autonomous Payment Mandate binds to."""
        return CredentialChallenge(
            nonce=self.nonces.issue(), audience=AUD_CREDENTIALS_PROVIDER
        )

    def issue_credential(self, request: CredentialRequest) -> CredentialResponse:
        """AP2 spec §Verification → Credential Provider, then mint a token."""
        if request.checkout_hash in self._spent_checkouts:
            return CredentialResponse(
                accepted=False,
                refused_by="Credentials Provider",
                error=ERR_INVALID_CREDENTIAL,
                error_description=(
                    "a credential has already been issued for this checkout"
                ),
            )

        autonomous = "~~" in request.payment_mandate
        if autonomous:
            if not request.challenge:
                return CredentialResponse(
                    accepted=False,
                    refused_by="Credentials Provider",
                    error=ERR_INVALID_CREDENTIAL,
                    error_description=(
                        "an agent-signed mandate must be bound to a challenge "
                        "issued by this credentials provider"
                    ),
                )
            try:
                self.nonces.consume(request.challenge)
            except ReplayError as exc:
                return CredentialResponse(
                    accepted=False,
                    refused_by="Credentials Provider",
                    error=ERR_INVALID_CREDENTIAL,
                    error_description=str(exc),
                )

        context = (
            self.ledger.context(request.open_checkout_hash)
            if request.open_checkout_hash
            else None
        )
        try:
            verified = verify_payment_mandate(
                request.payment_mandate,
                self.trust_store,
                expected_aud=AUD_CREDENTIALS_PROVIDER,
                expected_nonce=request.challenge or "",
                expected_transaction_id=request.checkout_hash,
                open_checkout_hash=request.open_checkout_hash,
                mandate_context=context,
            )
        except MandateRejected as exc:
            return CredentialResponse(
                accepted=False,
                refused_by="Credentials Provider",
                error=exc.code,
                error_description=exc.description,
                violations=exc.violations,
            )

        instrument = self._instrument(verified.closed.payment_instrument.id)
        if instrument is None:
            return CredentialResponse(
                accepted=False,
                refused_by="Credentials Provider",
                error=ERR_INVALID_CREDENTIAL,
                error_description=(
                    f"instrument {verified.closed.payment_instrument.id!r} is not "
                    "enrolled with this credentials provider"
                ),
            )

        self._spent_checkouts.add(request.checkout_hash)
        if request.open_checkout_hash:
            self.ledger.record(
                request.open_checkout_hash,
                verified.closed.payment_amount.amount,
                time.time(),
            )

        return CredentialResponse(
            accepted=True,
            payment_credential=self._mint(verified.presentation, request, instrument),
        )

    # ── internals ────────────────────────────────────────────────────────────

    def _mint(
        self,
        payment_mandate_presentation: str,
        request: CredentialRequest,
        instrument: PaymentInstrument,
    ) -> str:
        """Wrap the verified Payment Mandate into a processor-bound credential.

        The spec suggests exactly this: *"One way this can be done is by
        providing the Closed Payment Mandate inside the Payment Credential."*
        The processor therefore re-verifies the user's authorisation itself
        rather than taking the credentials provider's word for it.
        """
        now = int(time.time())
        payload = {
            "iss": self.issuer,
            "aud": AUD_PAYMENT_PROCESSOR,
            "iat": now,
            "exp": now + CREDENTIAL_TTL_SECONDS,
            "instrument": instrument.model_dump(exclude_none=True),
            "checkout_hash": request.checkout_hash,
            "open_checkout_hash": request.open_checkout_hash,
            "payment_mandate": payment_mandate_presentation,
            "challenge": request.challenge,
        }
        return create_jwt(
            {"alg": "ES256", "typ": "JWT", "kid": self.kid}, payload, self.signing_key
        )

    def _instrument(self, instrument_id: str) -> PaymentInstrument | None:
        return next((i for i in self.instruments if i.id == instrument_id), None)
