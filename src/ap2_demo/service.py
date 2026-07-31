"""FastAPI apps — one per AP2 role, each a separate process.

Every service loads exactly one private key (its own) from ``.ap2-keys/`` and
discovers the public keys it is willing to trust over JWKS. Run them with::

    ap2-demo serve

and then drive a scenario against them with ``--transport http``.
"""

from __future__ import annotations

from pathlib import Path

import httpx
from fastapi import FastAPI, Query

from ap2_demo.catalog import Catalog
from ap2_demo.config import ROLES, TRUSTED_PEERS, Role
from ap2_demo.keys import KeyRing, RemoteTrustStore, TrustStore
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
    PaymentRequest,
    PaymentResult,
    ProductView,
    SignedMandates,
)
from ap2_demo.roles.credentials_provider import CredentialsProviderRole
from ap2_demo.roles.merchant import MerchantRole
from ap2_demo.roles.payment_processor import PaymentProcessorRole
from ap2_demo.roles.trusted_surface import TrustedSurfaceRole


def _jwks_url(role: Role) -> str:
    return f"{ROLES[role].base_url}/.well-known/jwks.json"


def _remote_trust(role: Role) -> TrustStore:
    """Peers this role will accept signatures from, resolved lazily over HTTP.

    The service starts knowing only *which* peers it trusts, not their keys.
    That is what lets the five processes start in any order.
    """
    return RemoteTrustStore(
        {ROLES[peer].kid: _jwks_url(peer) for peer in TRUSTED_PEERS[role]}
    )


def _with_jwks(app: FastAPI, keyring: KeyRing, role: Role) -> FastAPI:
    @app.get("/.well-known/jwks.json")
    def jwks() -> dict:
        return keyring.jwks(role)

    @app.get("/healthz")
    def healthz() -> dict:
        return {"role": role.value, "issuer": ROLES[role].issuer}

    return app


class _HttpPaymentProcessor:
    """The merchant's view of its processor, over the wire."""

    def __init__(self, base_url: str) -> None:
        self._http = httpx.Client(base_url=base_url, timeout=20.0)

    def authorize(self, request: PaymentRequest) -> PaymentResult:
        response = self._http.post("/payments", json=request.model_dump(mode="json"))
        response.raise_for_status()
        return PaymentResult.model_validate(response.json())


# ── App factories ────────────────────────────────────────────────────────────


def merchant_app(keyring: KeyRing) -> FastAPI:
    role = MerchantRole(
        signing_key=keyring.private(Role.MERCHANT),
        kid=ROLES[Role.MERCHANT].kid,
        issuer=ROLES[Role.MERCHANT].issuer,
        trust_store=_remote_trust(Role.MERCHANT),
        payment_processor=_HttpPaymentProcessor(ROLES[Role.PAYMENT_PROCESSOR].base_url),
        catalog=Catalog(),
    )
    app = FastAPI(title="AP2 Demo · Merchant")
    app.state.role = role

    @app.get("/products", response_model=list[ProductView])
    def products(
        merchant_id: str | None = None, on_sale_only: bool = Query(default=False)
    ):
        return role.products(merchant_id=merchant_id, on_sale_only=on_sale_only)

    @app.post("/checkouts", response_model=CheckoutSession)
    def create_checkout(request: CreateCheckoutRequest):
        return role.create_checkout(request)

    @app.post("/checkouts/complete", response_model=CheckoutResult)
    def complete_checkout(request: CompleteCheckoutRequest):
        return role.complete_checkout(request)

    @app.post("/inventory/open-sales")
    def open_sales() -> dict:
        """The ticket drop. Out of AP2's scope; here so the demo has a clock."""
        role.catalog.open_sales()
        return {"on_sale": True}

    return _with_jwks(app, keyring, Role.MERCHANT)


def credentials_provider_app(keyring: KeyRing) -> FastAPI:
    role = CredentialsProviderRole(
        signing_key=keyring.private(Role.CREDENTIALS_PROVIDER),
        kid=ROLES[Role.CREDENTIALS_PROVIDER].kid,
        issuer=ROLES[Role.CREDENTIALS_PROVIDER].issuer,
        trust_store=_remote_trust(Role.CREDENTIALS_PROVIDER),
    )
    app = FastAPI(title="AP2 Demo · Credentials Provider")
    app.state.role = role

    @app.get("/instruments", response_model=list[InstrumentView])
    def instruments():
        return role.list_instruments()

    @app.post("/challenges", response_model=CredentialChallenge)
    def challenge():
        return role.challenge()

    @app.post("/credentials", response_model=CredentialResponse)
    def issue(request: CredentialRequest):
        return role.issue_credential(request)

    return _with_jwks(app, keyring, Role.CREDENTIALS_PROVIDER)


def payment_processor_app(keyring: KeyRing) -> FastAPI:
    role = PaymentProcessorRole(
        signing_key=keyring.private(Role.PAYMENT_PROCESSOR),
        kid=ROLES[Role.PAYMENT_PROCESSOR].kid,
        issuer=ROLES[Role.PAYMENT_PROCESSOR].issuer,
        trust_store=_remote_trust(Role.PAYMENT_PROCESSOR),
    )
    app = FastAPI(title="AP2 Demo · Merchant Payment Processor")
    app.state.role = role

    @app.post("/payments", response_model=PaymentResult)
    def authorize(request: PaymentRequest):
        return role.authorize(request)

    return _with_jwks(app, keyring, Role.PAYMENT_PROCESSOR)


def trusted_surface_app(keyring: KeyRing) -> FastAPI:
    role = TrustedSurfaceRole(
        signing_key=keyring.private(Role.TRUSTED_SURFACE),
        kid=ROLES[Role.TRUSTED_SURFACE].kid,
    )
    app = FastAPI(title="AP2 Demo · Trusted Surface")
    app.state.role = role

    @app.post("/mandates/direct", response_model=SignedMandates)
    def approve_direct(request: DirectApprovalRequest):
        return role.approve_direct(request)

    @app.post("/mandates/autonomous", response_model=SignedMandates)
    def approve_autonomous(request: AutonomousApprovalRequest):
        return role.approve_autonomous(request)

    @app.get("/consent-log")
    def consent_log() -> list[dict]:
        """Everything this surface has shown a user. Useful for auditing."""
        return [screen.model_dump() for screen in role.screens]

    return _with_jwks(app, keyring, Role.TRUSTED_SURFACE)


APPS = {
    Role.MERCHANT: merchant_app,
    Role.CREDENTIALS_PROVIDER: credentials_provider_app,
    Role.PAYMENT_PROCESSOR: payment_processor_app,
    Role.TRUSTED_SURFACE: trusted_surface_app,
}


def build(role: Role, key_dir: Path | str | None = None) -> FastAPI:
    return APPS[role](KeyRing.load_or_create(key_dir))


# Uvicorn entry points: ``uvicorn ap2_demo.service:merchant --factory``.
def merchant() -> FastAPI:
    return build(Role.MERCHANT)


def credentials_provider() -> FastAPI:
    return build(Role.CREDENTIALS_PROVIDER)


def payment_processor() -> FastAPI:
    return build(Role.PAYMENT_PROCESSOR)


def trusted_surface() -> FastAPI:
    return build(Role.TRUSTED_SURFACE)


#: ``role -> "module:factory"``, used by ``ap2-demo serve``.
ENTRYPOINTS = {
    Role.MERCHANT: "ap2_demo.service:merchant",
    Role.CREDENTIALS_PROVIDER: "ap2_demo.service:credentials_provider",
    Role.PAYMENT_PROCESSOR: "ap2_demo.service:payment_processor",
    Role.TRUSTED_SURFACE: "ap2_demo.service:trusted_surface",
}
