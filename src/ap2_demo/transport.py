"""HTTP clients for the roles, satisfying the same ports as the objects.

Running the demo over HTTP is not decoration. It forces every mandate to survive
serialisation, forces each service to hold only its own private key, and makes
the trust boundaries the code claims to have actually real: the merchant process
genuinely cannot sign a Payment Mandate, because it genuinely does not have the
Trusted Surface's key.
"""

from __future__ import annotations

import httpx

from ap2_demo.config import ROLES, Role
from ap2_demo.messages import (
    AutonomousApprovalRequest,
    CheckoutResult,
    CheckoutSession,
    CompleteCheckoutRequest,
    CreateCheckoutRequest,
    CredentialChallenge,
    CredentialRequest,
    CredentialResponse,
    DirectApprovalRequest,
    InstrumentView,
    ProductView,
    SignedMandates,
)


class _Client:
    def __init__(self, base_url: str, timeout: float = 20.0) -> None:
        self._http = httpx.Client(base_url=base_url, timeout=timeout)

    def _get(self, path: str, **params):
        response = self._http.get(
            path, params={k: v for k, v in params.items() if v is not None}
        )
        response.raise_for_status()
        return response.json()

    def _post(self, path: str, payload):
        response = self._http.post(
            path, json=payload.model_dump(mode="json", exclude_none=False)
        )
        response.raise_for_status()
        return response.json()

    def close(self) -> None:
        self._http.close()


class HttpMerchant(_Client):
    def products(
        self, *, merchant_id: str | None = None, on_sale_only: bool = False
    ) -> list[ProductView]:
        data = self._get(
            "/products", merchant_id=merchant_id, on_sale_only=str(on_sale_only).lower()
        )
        return [ProductView.model_validate(item) for item in data]

    def create_checkout(self, request: CreateCheckoutRequest) -> CheckoutSession:
        return CheckoutSession.model_validate(self._post("/checkouts", request))

    def complete_checkout(self, request: CompleteCheckoutRequest) -> CheckoutResult:
        return CheckoutResult.model_validate(self._post("/checkouts/complete", request))


class HttpCredentialsProvider(_Client):
    def list_instruments(self) -> list[InstrumentView]:
        return [InstrumentView.model_validate(i) for i in self._get("/instruments")]

    def challenge(self) -> CredentialChallenge:
        response = self._http.post("/challenges")
        response.raise_for_status()
        return CredentialChallenge.model_validate(response.json())

    def issue_credential(self, request: CredentialRequest) -> CredentialResponse:
        return CredentialResponse.model_validate(self._post("/credentials", request))


class HttpTrustedSurface(_Client):
    def approve_direct(self, request: DirectApprovalRequest) -> SignedMandates:
        return SignedMandates.model_validate(self._post("/mandates/direct", request))

    def approve_autonomous(self, request: AutonomousApprovalRequest) -> SignedMandates:
        return SignedMandates.model_validate(
            self._post("/mandates/autonomous", request)
        )


def clients() -> tuple[HttpMerchant, HttpCredentialsProvider, HttpTrustedSurface]:
    """Clients pointed at the locally running services."""
    return (
        HttpMerchant(ROLES[Role.MERCHANT].base_url),
        HttpCredentialsProvider(ROLES[Role.CREDENTIALS_PROVIDER].base_url),
        HttpTrustedSurface(ROLES[Role.TRUSTED_SURFACE].base_url),
    )
