"""Protocol-level properties, below the scenarios."""

from __future__ import annotations

import json

import pytest
from ap2.sdk.disclosure_metadata import DisclosureMetadata
from ap2.sdk.generated.open_payment_mandate import OpenPaymentMandate
from ap2.sdk.generated.payment_mandate import PaymentMandate
from ap2.sdk.generated.types.amount import Amount
from ap2.sdk.generated.types.merchant import Merchant
from ap2.sdk.generated.types.payment_instrument import PaymentInstrument

from ap2_demo.config import ROLES, TRUSTED_PEERS, Role
from ap2_demo.keys import KeyRing, cnf_claim, generate_key
from ap2_demo.messages import (
    AutonomousApprovalRequest,
    ConsentRow,
    ConsentScreen,
)
from ap2_demo.protocol import (
    MANDATE_CLIENT,
    NonceStore,
    ReplayError,
    checkout_hash,
    peek_mandate_payloads,
    receipt_reference,
)
from ap2_demo.roles.trusted_surface import TrustedSurfaceRole
from ap2_demo.scenarios import human_not_present

# ── Binding ──────────────────────────────────────────────────────────────────


def test_checkout_and_payment_mandates_share_one_digest(world):
    """The link that stops a payment authorised for one cart paying for another."""
    outcome = human_not_present.run(world, verbose=False)
    checkout = _closed(outcome.checkout_mandate, "mandate.checkout.1")
    payment = _closed(outcome.payment_mandate, "mandate.payment.1")
    assert checkout["checkout_hash"] == payment["transaction_id"]
    assert checkout["checkout_hash"] == outcome.session.checkout_hash


def test_checkout_hash_is_the_digest_of_the_merchant_signed_jwt(world):
    outcome = human_not_present.run(world, verbose=False)
    checkout = _closed(outcome.checkout_mandate, "mandate.checkout.1")
    assert checkout["checkout_hash"] == checkout_hash(outcome.session.checkout_jwt)


def test_receipts_bind_to_the_closed_mandate_not_the_whole_chain(world):
    """A receipt reference must survive however many delegation hops preceded it."""
    outcome = human_not_present.run(world, verbose=False)
    receipt = json.loads(_jwt_payload(outcome.checkout_receipt_jwt))
    assert receipt["reference"] == receipt_reference(outcome.checkout_mandate)


def test_the_open_payment_mandate_is_pinned_to_the_open_checkout_mandate(
    authorization,
):
    """Otherwise an agent could pair a spending limit with someone else's basket."""
    payload = _payload(authorization.open_payment_mandate, "mandate.payment.open.1")
    reference = next(
        c for c in payload["constraints"] if c["type"] == "payment.reference"
    )
    assert reference["conditional_transaction_id"] == authorization.open_checkout_hash


# ── Key binding ──────────────────────────────────────────────────────────────


def test_the_surface_refuses_to_sign_an_open_mandate_without_cnf():
    """An open mandate with no holder key is a bearer token."""
    surface = TrustedSurfaceRole(
        signing_key=generate_key("k"), kid=ROLES[Role.TRUSTED_SURFACE].kid
    )
    request = AutonomousApprovalRequest(
        open_checkout_mandate={
            "vct": "mandate.checkout.open.1",
            "constraints": [],
            "cnf": {},
        },
        open_payment_mandate={
            "vct": "mandate.payment.open.1",
            "constraints": [],
            "cnf": {},
        },
        screen=ConsentScreen(
            title="t", mode="autonomous", rows=[ConsentRow(label="a", value="b")]
        ),
    )
    with pytest.raises(ValueError, match="cnf"):
        surface.approve_autonomous(request)


def test_open_mandates_carry_the_agents_public_key(dropped, authorization):
    agent_key = dropped.keyring.public(Role.SHOPPING_AGENT)
    expected = json.loads(agent_key.export())
    for token in (
        authorization.open_checkout_mandate,
        authorization.open_payment_mandate,
    ):
        payload = peek_mandate_payloads(token)[0]
        assert payload["cnf"]["jwk"]["x"] == expected["x"]


# ── Selective disclosure ─────────────────────────────────────────────────────


def test_an_agent_can_withhold_claims_a_verifier_does_not_need():
    """AP2's privacy lever: reveal only what the constraint evaluation requires.

    Here the agent proves the amount is inside the user's pre-set limit without
    revealing which payee the user had also pre-set.
    """
    user_key = generate_key("user-1")
    agent_key = generate_key("agent-1")

    open_token = MANDATE_CLIENT.create(
        payloads=[
            OpenPaymentMandate(
                constraints=[],
                cnf=cnf_claim(agent_key),
                payee=Merchant(id="m-1", name="Private Shop"),
                payment_amount=Amount(amount=1000, currency="USD"),
            )
        ],
        issuer_key=user_key,
        sd=DisclosureMetadata(sd_keys=["payee", "payment_amount"]),
    )
    presentation = MANDATE_CLIENT.present(
        holder_key=agent_key,
        mandate_token=open_token,
        payloads=[
            PaymentMandate(
                transaction_id="tx",
                payee=Merchant(id="m-1", name="Private Shop"),
                payment_amount=Amount(amount=1000, currency="USD"),
                payment_instrument=PaymentInstrument(id="pi", type="card"),
            )
        ],
        claims_to_disclose={"payment_amount": True},
        aud="credentials-provider",
        nonce="n",
    )

    from ap2_demo.keys import TrustStore

    store = TrustStore()
    store.add("user-1", user_key)
    payloads = MANDATE_CLIENT.verify(
        token=presentation,
        key_or_provider=store.key_provider(),
        expected_aud="credentials-provider",
        expected_nonce="n",
    )
    assert payloads[0]["payment_amount"]["amount"] == 1000
    assert "payee" not in payloads[0], "the payee should have stayed hidden"


def test_each_verifier_only_sees_its_own_mandate(world):
    """The merchant never receives the payment constraints, and vice versa."""
    outcome = human_not_present.run(world, verbose=False)
    checkout_side = _payload(outcome.checkout_mandate, "mandate.checkout.open.1")
    payment_side = _payload(outcome.payment_mandate, "mandate.payment.open.1")
    checkout_types = {c["type"] for c in checkout_side["constraints"]}
    payment_types = {c["type"] for c in payment_side["constraints"]}
    assert checkout_types.isdisjoint(payment_types)
    assert all(t.startswith("checkout.") for t in checkout_types)
    assert all(t.startswith("payment.") for t in payment_types)


# ── Trust ────────────────────────────────────────────────────────────────────


def test_verifiers_do_not_hold_each_others_keys():
    """Give everyone every key and the demo still passes — while proving nothing."""
    keyring = KeyRing.ephemeral()
    from ap2_demo.world import trust_store_for

    merchant_store = trust_store_for(Role.MERCHANT, keyring)
    with pytest.raises(ValueError, match="untrusted"):
        merchant_store.get(ROLES[Role.CREDENTIALS_PROVIDER].kid)


def test_the_trusted_surface_trusts_nobody():
    """It only signs; it never verifies, so it needs no peer keys."""
    assert TRUSTED_PEERS[Role.TRUSTED_SURFACE] == []


# ── Freshness ────────────────────────────────────────────────────────────────


def test_a_nonce_can_only_be_spent_once():
    store = NonceStore()
    nonce = store.issue()
    store.consume(nonce)
    with pytest.raises(ReplayError, match="already been used"):
        store.consume(nonce)


def test_an_unissued_nonce_is_rejected():
    with pytest.raises(ReplayError, match="never issued"):
        NonceStore().consume("made-up")


# ── helpers ──────────────────────────────────────────────────────────────────


def _payload(token: str, vct: str) -> dict:
    for payload in peek_mandate_payloads(token):
        if payload["vct"] == vct:
            return payload
    raise AssertionError(f"no {vct} in the presentation")


def _closed(token: str, vct: str) -> dict:
    return _payload(token, vct)


def _jwt_payload(jwt: str) -> bytes:
    from ap2.sdk.utils import b64url_decode

    return b64url_decode(jwt.split(".")[1])
