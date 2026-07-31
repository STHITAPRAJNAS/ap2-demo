"""The interfaces the Shopping Agent talks through.

Each of these is satisfied twice: by the in-process role object, and by an
httpx-backed client in :mod:`ap2_demo.transport`. Scenarios pick a transport at
startup and the agent never knows which one it got.
"""

from __future__ import annotations

from typing import Protocol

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


class MerchantPort(Protocol):
    def products(
        self, *, merchant_id: str | None = None, on_sale_only: bool = False
    ) -> list[ProductView]: ...

    def create_checkout(self, request: CreateCheckoutRequest) -> CheckoutSession: ...

    def complete_checkout(self, request: CompleteCheckoutRequest) -> CheckoutResult: ...


class CredentialsProviderPort(Protocol):
    def list_instruments(self) -> list[InstrumentView]: ...

    def challenge(self) -> CredentialChallenge: ...

    def issue_credential(self, request: CredentialRequest) -> CredentialResponse: ...


class TrustedSurfacePort(Protocol):
    def approve_direct(self, request: DirectApprovalRequest) -> SignedMandates: ...

    def approve_autonomous(
        self, request: AutonomousApprovalRequest
    ) -> SignedMandates: ...
