"""Mandate verification, shared by every verifying role.

AP2 spec §Verification assigns each role a checklist. The mechanics are the same
in both directions — resolve the root key, verify the delegation chain, then
evaluate the open mandate's constraints against the closed one — so they live
here once and the roles differ only in *what* they compare against.

A crucial property: the same closed mandate is what gets verified in both modes.
Human-present differs only in who signed it (the user, directly) versus
human-not-present (the agent, key-bound to a user-signed open mandate).
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ap2.sdk.checkout_mandate_chain import CheckoutMandateChain
from ap2.sdk.constraints import MandateContext
from ap2.sdk.generated.checkout_mandate import CheckoutMandate
from ap2.sdk.generated.open_checkout_mandate import OpenCheckoutMandate
from ap2.sdk.generated.open_payment_mandate import OpenPaymentMandate
from ap2.sdk.generated.payment_mandate import PaymentMandate
from ap2.sdk.payment_mandate_chain import PaymentMandateChain
from ap2.sdk.sdjwt import common

from ap2_demo.keys import TrustStore
from ap2_demo.protocol import MANDATE_CLIENT

#: AP2 spec §Errors. Verifiers return these codes in the receipt they must
#: issue whether they accept or reject.
ERR_INVALID_CREDENTIAL = "invalid_credential"
ERR_UNRESOLVED_CONSTRAINT = "unresolved_constraint"
ERR_INVALID_MANDATE = "invalid_mandate"


class MandateRejected(Exception):
    """A presented mandate failed verification.

    ``code`` is one of the AP2 error codes; ``violations`` carries the
    individual constraint failures so a caller can show the user precisely
    which limit their agent tried to exceed.
    """

    def __init__(
        self, code: str, description: str, violations: list[str] | None = None
    ):
        super().__init__(description)
        self.code = code
        self.description = description
        self.violations = violations or []


@dataclass
class VerifiedCheckoutMandate:
    closed: CheckoutMandate
    #: ``None`` in the human-present flow — there is nothing to delegate.
    open: OpenCheckoutMandate | None
    presentation: str
    signer_kid: str

    @property
    def human_present(self) -> bool:
        return self.open is None


@dataclass
class VerifiedPaymentMandate:
    closed: PaymentMandate
    open: OpenPaymentMandate | None
    presentation: str
    signer_kid: str

    @property
    def human_present(self) -> bool:
        return self.open is None


def root_kid(token: str) -> str:
    """The ``kid`` of the key that signed the first hop of a presentation."""
    first = token.split("~~", 1)[0]
    header = common.parse_token(first if first.endswith("~") else first + "~").header
    kid = header.get("kid")
    if not isinstance(kid, str):
        raise MandateRejected(
            ERR_INVALID_CREDENTIAL, "mandate root header carries no 'kid'"
        )
    return kid


def _is_chain(token: str) -> bool:
    return "~~" in token


def verify_checkout_mandate(
    token: str,
    trust_store: TrustStore,
    *,
    expected_aud: str,
    expected_nonce: str,
    expected_checkout_hash: str,
    checkout_jwt: str,
) -> VerifiedCheckoutMandate:
    """The Merchant's checklist (AP2 spec §Verification → Merchant).

    1. verify the SD-JWT delegation chain and its key binding;
    2. check the closed mandate's ``checkout_hash`` equals the hash of the
       Checkout JWT the merchant itself issued;
    3. if an open mandate is present, evaluate every constraint against the
       actual checkout.
    """
    kid = root_kid(token)
    signing_key = _resolve(trust_store, kid)

    if _is_chain(token):
        try:
            payloads = MANDATE_CLIENT.verify(
                token=token,
                key_or_provider=trust_store.key_provider(),
                expected_aud=expected_aud,
                expected_nonce=expected_nonce,
            )
        except Exception as exc:
            raise MandateRejected(ERR_INVALID_CREDENTIAL, str(exc)) from exc
        chain = CheckoutMandateChain.parse(payloads)
        violations = chain.verify(
            expected_checkout_hash=expected_checkout_hash, checkout_jwt=checkout_jwt
        )
        if violations:
            raise MandateRejected(
                ERR_UNRESOLVED_CONSTRAINT,
                "checkout does not satisfy the user's authorisation",
                violations,
            )
        return VerifiedCheckoutMandate(
            closed=chain.closed_mandate,
            open=chain.open_mandate,
            presentation=token,
            signer_kid=kid,
        )

    # Human present: the user signed the closed mandate directly, so there is
    # no key binding and no constraint set — the cart itself was approved.
    try:
        mandate = MANDATE_CLIENT.verify(
            token=token, key_or_provider=signing_key, payload_type=CheckoutMandate
        )
    except Exception as exc:
        raise MandateRejected(ERR_INVALID_CREDENTIAL, str(exc)) from exc
    closed = mandate.mandate_payload
    if closed.checkout_hash != expected_checkout_hash:
        raise MandateRejected(
            ERR_INVALID_MANDATE,
            "checkout_hash mismatch",
            [
                "Checkout checkout_hash mismatch: expected "
                f"{expected_checkout_hash}, got {closed.checkout_hash}"
            ],
        )
    return VerifiedCheckoutMandate(
        closed=closed, open=None, presentation=token, signer_kid=kid
    )


def verify_payment_mandate(
    token: str,
    trust_store: TrustStore,
    *,
    expected_aud: str,
    expected_nonce: str,
    expected_transaction_id: str,
    open_checkout_hash: str | None = None,
    mandate_context: MandateContext | None = None,
) -> VerifiedPaymentMandate:
    """The Credentials Provider's checklist (AP2 spec §Credential Provider).

    Same shape as the merchant's, but the comparison is against the payment
    side: the closed mandate's ``transaction_id`` must be the digest of the very
    checkout being paid for, and amount / payee / instrument / recurrence
    constraints must all hold.
    """
    kid = root_kid(token)
    signing_key = _resolve(trust_store, kid)

    if _is_chain(token):
        try:
            payloads = MANDATE_CLIENT.verify(
                token=token,
                key_or_provider=trust_store.key_provider(),
                expected_aud=expected_aud,
                expected_nonce=expected_nonce,
            )
        except Exception as exc:
            raise MandateRejected(ERR_INVALID_CREDENTIAL, str(exc)) from exc
        chain = PaymentMandateChain.parse(payloads)
        violations = chain.verify(
            expected_transaction_id=expected_transaction_id,
            expected_open_checkout_hash=open_checkout_hash,
            mandate_context=mandate_context,
        )
        if violations:
            raise MandateRejected(
                ERR_UNRESOLVED_CONSTRAINT,
                "payment does not satisfy the user's authorisation",
                violations,
            )
        return VerifiedPaymentMandate(
            closed=chain.closed_mandate,
            open=chain.open_mandate,
            presentation=token,
            signer_kid=kid,
        )

    try:
        mandate = MANDATE_CLIENT.verify(
            token=token, key_or_provider=signing_key, payload_type=PaymentMandate
        )
    except Exception as exc:
        raise MandateRejected(ERR_INVALID_CREDENTIAL, str(exc)) from exc
    closed = mandate.mandate_payload
    if closed.transaction_id != expected_transaction_id:
        raise MandateRejected(
            ERR_INVALID_MANDATE,
            "transaction_id mismatch",
            [
                "Payment transaction_id mismatch: expected "
                f"{expected_transaction_id}, got {closed.transaction_id}"
            ],
        )
    return VerifiedPaymentMandate(
        closed=closed, open=None, presentation=token, signer_kid=kid
    )


def _resolve(trust_store: TrustStore, kid: str):
    try:
        return trust_store.get(kid)
    except ValueError as exc:
        raise MandateRejected(ERR_INVALID_CREDENTIAL, str(exc)) from exc


@dataclass
class UsageLedger:
    """Per-open-mandate spend history, for recurrence and budget constraints.

    An open mandate that says "up to $400 a month" is only meaningful if the
    verifier remembers what has already been spent under it. AP2 puts that
    memory on the verifier; this is the minimal version of it.
    """

    _entries: dict[str, MandateContext] = field(default_factory=dict)

    def context(self, open_mandate_hash: str) -> MandateContext:
        return self._entries.get(open_mandate_hash, MandateContext())

    def record(self, open_mandate_hash: str, amount: int, at: float) -> None:
        current = self.context(open_mandate_hash)
        self._entries[open_mandate_hash] = MandateContext(
            total_amount=current.total_amount + amount,
            total_uses=current.total_uses + 1,
            last_used_date=at,
        )
