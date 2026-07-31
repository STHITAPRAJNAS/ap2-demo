"""Merchant Payment Processor — the last party before money actually moves.

The MPP is handed a credential by the merchant, not by the agent, and it trusts
neither of them. Per AP2 spec §Verification → Merchant Payment Processor it must
satisfy itself that the credential is *scoped to this checkout* — which it does
by re-verifying the user's Payment Mandate that the Credentials Provider sealed
inside the credential.

That re-verification is why an agent cannot get a credential authorised for a
$40 cart and settle a $400 one against it.
"""

from __future__ import annotations

import json
import time
import uuid
from dataclasses import dataclass, field

from ap2.sdk.generated.payment_receipt import PaymentReceipt
from ap2.sdk.jwt_helper import create_jwt, verify_jwt
from ap2.sdk.utils import b64url_decode
from jwcrypto.jwk import JWK

from ap2_demo.config import AUD_CREDENTIALS_PROVIDER, AUD_PAYMENT_PROCESSOR
from ap2_demo.keys import TrustStore
from ap2_demo.messages import PaymentRequest, PaymentResult
from ap2_demo.protocol import receipt_reference
from ap2_demo.verification import (
    ERR_INVALID_CREDENTIAL,
    ERR_INVALID_MANDATE,
    MandateRejected,
    verify_payment_mandate,
)


@dataclass
class Settlement:
    payment_id: str
    amount: int
    currency: str
    instrument_id: str
    checkout_hash: str


@dataclass
class PaymentProcessorRole:
    signing_key: JWK
    kid: str
    issuer: str
    trust_store: TrustStore
    settlements: list[Settlement] = field(default_factory=list)

    def authorize(self, request: PaymentRequest) -> PaymentResult:
        try:
            credential = self._open_credential(request.payment_credential)
        except MandateRejected as exc:
            return self._error(exc.code, exc.description)

        if credential.get("checkout_hash") != request.checkout_hash:
            return self._error(
                ERR_INVALID_MANDATE,
                "credential is scoped to a different checkout",
                [
                    "Credential checkout_hash mismatch: expected "
                    f"{request.checkout_hash}, got {credential.get('checkout_hash')}"
                ],
            )

        presentation = credential.get("payment_mandate")
        if not isinstance(presentation, str):
            return self._error(
                ERR_INVALID_CREDENTIAL, "credential carries no payment mandate"
            )

        try:
            verified = verify_payment_mandate(
                presentation,
                self.trust_store,
                expected_aud=AUD_CREDENTIALS_PROVIDER,
                expected_nonce=credential.get("challenge") or "",
                expected_transaction_id=request.checkout_hash,
                open_checkout_hash=credential.get("open_checkout_hash"),
            )
        except MandateRejected as exc:
            return self._error(exc.code, exc.description, exc.violations)

        reference = _reference(presentation)
        amount = verified.closed.payment_amount
        if amount.amount != request.amount or amount.currency != request.currency:
            return self._error(
                ERR_INVALID_MANDATE,
                "the amount being charged is not the amount the user authorised",
                [
                    f"Authorised {amount.amount} {amount.currency}, "
                    f"merchant is charging {request.amount} {request.currency}"
                ],
                reference=reference,
            )

        # Settlement itself is out of AP2's scope — the protocol produces the
        # authorisation record, the rail moves the money.
        payment_id = f"pay_{uuid.uuid4().hex[:16]}"
        self.settlements.append(
            Settlement(
                payment_id=payment_id,
                amount=amount.amount,
                currency=amount.currency,
                instrument_id=verified.closed.payment_instrument.id,
                checkout_hash=request.checkout_hash,
            )
        )
        receipt = PaymentReceipt.model_validate(
            {
                "status": "Success",
                "iss": self.issuer,
                "iat": int(time.time()),
                "reference": reference,
                "payment_id": payment_id,
                "psp_confirmation_id": f"psp_{uuid.uuid4().hex[:12]}",
                "network_confirmation_id": f"net_{uuid.uuid4().hex[:12]}",
            }
        )
        return PaymentResult(
            accepted=True,
            receipt_jwt=self._sign(receipt),
            payment_id=payment_id,
            psp_confirmation_id=receipt.root.psp_confirmation_id,
        )

    # ── internals ────────────────────────────────────────────────────────────

    def _open_credential(self, credential_jwt: str) -> dict:
        header = _jwt_header(credential_jwt)
        kid = header.get("kid")
        if not isinstance(kid, str):
            raise MandateRejected(
                ERR_INVALID_CREDENTIAL, "payment credential header carries no 'kid'"
            )
        try:
            key = self.trust_store.get(kid)
        except ValueError as exc:
            raise MandateRejected(ERR_INVALID_CREDENTIAL, str(exc)) from exc
        try:
            payload = verify_jwt(credential_jwt, key)
        except Exception as exc:
            raise MandateRejected(
                ERR_INVALID_CREDENTIAL, f"payment credential signature invalid: {exc}"
            ) from exc

        if payload.get("aud") != AUD_PAYMENT_PROCESSOR:
            raise MandateRejected(
                ERR_INVALID_CREDENTIAL,
                f"payment credential is addressed to {payload.get('aud')!r}",
            )
        if int(payload.get("exp", 0)) < int(time.time()):
            raise MandateRejected(ERR_INVALID_CREDENTIAL, "payment credential expired")
        return payload

    def _sign(self, receipt: PaymentReceipt) -> str:
        return create_jwt(
            {"alg": "ES256", "typ": "JWT", "kid": self.kid},
            receipt.model_dump(mode="json", exclude_none=True),
            self.signing_key,
        )

    def _error(
        self,
        code: str,
        description: str,
        violations: list[str] | None = None,
        reference: str = "",
    ) -> PaymentResult:
        payment_id = f"pay_{uuid.uuid4().hex[:16]}"
        receipt = PaymentReceipt.model_validate(
            {
                "status": "Error",
                "iss": self.issuer,
                "iat": int(time.time()),
                "reference": reference,
                "payment_id": payment_id,
                "error": code,
                "error_description": description,
            }
        )
        return PaymentResult(
            accepted=False,
            refused_by="Merchant Payment Processor",
            receipt_jwt=self._sign(receipt),
            payment_id=payment_id,
            error=code,
            error_description=description,
            violations=violations or [],
        )


def _jwt_header(token: str) -> dict:
    return json.loads(b64url_decode(token.split(".")[0]))


def _reference(presentation: str) -> str:
    try:
        return receipt_reference(presentation)
    except Exception:  # pragma: no cover - only on a malformed presentation
        return ""
