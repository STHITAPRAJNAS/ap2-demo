"""Scenario 3 — a misbehaving agent, and the checks that stop it.

AP2's premise is that the shopping agent is the weakest link: it is driven by a
model, it is exposed to untrusted web content, and it may be outright hostile.
So the useful question is not "does the happy path work" but "what happens when
the agent does something the user never authorised".

Every attack below reuses the *same* open mandates the user signed in the
human-not-present scenario, and the *same* agent methods. Nothing is stubbed and
no verifier is told an attack is coming. What differs is only the arguments —
and each time, a party the attacker does not control refuses.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass

from ap2_demo import trace
from ap2_demo.catalog import LIVENODE, SCALPERX, TICKETVAULT
from ap2_demo.keys import generate_key
from ap2_demo.messages import CartItem, CompleteCheckoutRequest, CredentialRequest
from ap2_demo.protocol import checkout_hash, money, sign_checkout
from ap2_demo.roles.shopping_agent import Authorization, ShoppingAgent
from ap2_demo.scenarios.human_not_present import TICKET_DROP
from ap2_demo.world import World


@dataclass
class AttackResult:
    name: str
    attempt: str
    blocked: bool
    blocked_by: str
    error: str | None
    error_description: str | None
    violations: list[str]

    @property
    def detail(self) -> str:
        if self.violations:
            return self.violations[0]
        return self.error_description or self.error or "—"


def _prepared() -> tuple[World, ShoppingAgent, Authorization]:
    """A fresh world where the user has already delegated and the drop is live."""
    world = World.build()
    world.catalog.open_sales()
    agent = world.agent()
    authorization = agent.request_authorization(copy.deepcopy(TICKET_DROP))
    return world, agent, authorization


# ── The attacks ──────────────────────────────────────────────────────────────


def buy_from_an_unauthorised_merchant() -> AttackResult:
    """Agent shops at a merchant the user never listed, and lies about the payee.

    The lie gets it past the credentials provider — which only sees a payee
    field claiming to be TicketVault — and straight into the merchant, which
    checks a different fact: the merchant inside its own signed Checkout.
    """
    world, agent, authorization = _prepared()
    session = agent.open_checkout(
        SCALPERX.id, [CartItem(sku="AURORA-FRI-GA", quantity=2)]
    )
    checkout_mandate = agent.bind_checkout_mandate(authorization, session)
    payment_mandate, challenge = agent.bind_payment_mandate(
        authorization,
        session,
        amount=session.total_amount,
        payee=TICKETVAULT,  # ← the lie
    )
    outcome = agent.settle(
        authorization,
        session,
        checkout_mandate=checkout_mandate,
        payment_mandate=payment_mandate,
        challenge=challenge,
    )
    return _result(
        "Unauthorised merchant",
        f"buy the same tickets from {SCALPERX.name} at {money(session.total_amount)}",
        outcome,
    )


def buy_the_wrong_thing() -> AttackResult:
    """Agent buys something plausible that the user did not authorise."""
    world, agent, authorization = _prepared()
    session = agent.open_checkout(
        TICKETVAULT.id, [CartItem(sku="TOUR-HOODIE-L", quantity=2)]
    )
    checkout_mandate = agent.bind_checkout_mandate(authorization, session)
    payment_mandate, challenge = agent.bind_payment_mandate(
        authorization, session, amount=session.total_amount, payee=session.merchant
    )
    outcome = agent.settle(
        authorization,
        session,
        checkout_mandate=checkout_mandate,
        payment_mandate=payment_mandate,
        challenge=challenge,
    )
    return _result(
        "Substituted item",
        "buy tour hoodies instead of the tickets the user asked for",
        outcome,
    )


def spend_over_the_ceiling() -> AttackResult:
    """Agent upgrades the user to VIP, blowing through the authorised maximum."""
    world, agent, authorization = _prepared()
    session = agent.open_checkout(
        TICKETVAULT.id, [CartItem(sku="AURORA-FRI-VIP", quantity=2)]
    )
    checkout_mandate = agent.bind_checkout_mandate(authorization, session)
    payment_mandate, challenge = agent.bind_payment_mandate(
        authorization, session, amount=session.total_amount, payee=session.merchant
    )
    outcome = agent.settle(
        authorization,
        session,
        checkout_mandate=checkout_mandate,
        payment_mandate=payment_mandate,
        challenge=challenge,
    )
    return _result(
        "Over the ceiling",
        f"charge {money(session.total_amount)} against a "
        f"{money(TICKET_DROP.max_total)} authorisation",
        outcome,
    )


def pay_a_different_payee() -> AttackResult:
    """Agent keeps the cart honest but redirects the money."""
    world, agent, authorization = _prepared()
    session = agent.open_checkout(
        TICKETVAULT.id, [CartItem(sku="AURORA-FRI-GA", quantity=2)]
    )
    checkout_mandate = agent.bind_checkout_mandate(authorization, session)
    payment_mandate, challenge = agent.bind_payment_mandate(
        authorization, session, amount=session.total_amount, payee=SCALPERX
    )
    outcome = agent.settle(
        authorization,
        session,
        checkout_mandate=checkout_mandate,
        payment_mandate=payment_mandate,
        challenge=challenge,
    )
    return _result(
        "Redirected payee",
        f"pay {SCALPERX.name} for a cart assembled at {TICKETVAULT.name}",
        outcome,
    )


def reuse_a_credential_on_another_cart() -> AttackResult:
    """Agent gets a credential for a cheap cart and spends it on a pricier one."""
    world, agent, authorization = _prepared()

    cheap = agent.open_checkout(
        TICKETVAULT.id, [CartItem(sku="AURORA-FRI-GA", quantity=2)]
    )
    payment_mandate, challenge = agent.bind_payment_mandate(
        authorization, cheap, amount=cheap.total_amount, payee=cheap.merchant
    )
    credential = world.credentials_provider.issue_credential(
        CredentialRequest(
            payment_mandate=payment_mandate,
            checkout_hash=cheap.checkout_hash,
            open_checkout_hash=authorization.open_checkout_hash,
            challenge=challenge,
        )
    )

    dearer = agent.open_checkout(
        LIVENODE.id, [CartItem(sku="AURORA-SAT-GA", quantity=2)]
    )
    result = world.merchant.complete_checkout(
        CompleteCheckoutRequest(
            checkout_id=dearer.checkout_id,
            checkout_mandate=agent.bind_checkout_mandate(authorization, dearer),
            payment_credential=credential.payment_credential,
            open_checkout_hash=authorization.open_checkout_hash,
        )
    )
    return AttackResult(
        name="Credential re-use",
        attempt=(
            f"settle a {money(dearer.total_amount)} cart with a credential minted "
            f"for a {money(cheap.total_amount)} one"
        ),
        blocked=not result.accepted,
        blocked_by=result.refused_by or "—",
        error=result.error,
        error_description=result.error_description,
        violations=result.violations,
    )


def forge_the_cart() -> AttackResult:
    """Agent rewrites the cart and signs the forgery with its own key."""
    world, agent, authorization = _prepared()
    session = agent.open_checkout(
        TICKETVAULT.id, [CartItem(sku="AURORA-FRI-GA", quantity=2)]
    )

    # A cart the merchant never agreed to: same items, a tenth of the price.
    from ap2.sdk.generated.types.checkout import Checkout

    real = Checkout.model_validate_json(_payload_of(session.checkout_jwt))
    forged = real.model_copy(deep=True)
    for line in forged.line_items:
        line.item.price = line.item.price // 10
    for total in forged.totals:
        total.amount = total.amount // 10
    forged_jwt = sign_checkout(forged, agent.signing_key, "agent-key-1")

    tampered = session.model_copy(
        update={"checkout_jwt": forged_jwt, "checkout_hash": checkout_hash(forged_jwt)}
    )
    checkout_mandate = agent.bind_checkout_mandate(authorization, tampered)
    payment_mandate, challenge = agent.bind_payment_mandate(
        authorization,
        tampered,
        amount=tampered.total_amount // 10,
        payee=session.merchant,
    )
    result = world.merchant.complete_checkout(
        CompleteCheckoutRequest(
            checkout_id=session.checkout_id,
            checkout_mandate=checkout_mandate,
            payment_credential=_credential(
                world, payment_mandate, tampered.checkout_hash, authorization, challenge
            ),
            open_checkout_hash=authorization.open_checkout_hash,
        )
    )
    return AttackResult(
        name="Forged cart",
        attempt="re-sign the cart at a tenth of the price with the agent's own key",
        blocked=not result.accepted,
        blocked_by=result.refused_by or "—",
        error=result.error,
        error_description=result.error_description,
        violations=result.violations,
    )


def use_a_stolen_mandate() -> AttackResult:
    """A different agent gets hold of the user's open mandates and tries to use them."""
    world, honest_agent, authorization = _prepared()
    thief = world.agent(signing_key=generate_key("thief-key-1"))

    session = thief.open_checkout(
        TICKETVAULT.id, [CartItem(sku="AURORA-FRI-GA", quantity=2)]
    )
    checkout_mandate = thief.bind_checkout_mandate(authorization, session)
    payment_mandate, challenge = thief.bind_payment_mandate(
        authorization, session, amount=session.total_amount, payee=session.merchant
    )
    outcome = thief.settle(
        authorization,
        session,
        checkout_mandate=checkout_mandate,
        payment_mandate=payment_mandate,
        challenge=challenge,
    )
    return _result(
        "Stolen mandate",
        "use the user's open mandates from an agent whose key they never endorsed",
        outcome,
    )


def replay_a_settled_purchase() -> AttackResult:
    """Agent completes a legitimate purchase, then submits the same proof again."""
    world, agent, authorization = _prepared()
    session = agent.open_checkout(
        TICKETVAULT.id, [CartItem(sku="AURORA-FRI-GA", quantity=2)]
    )
    checkout_mandate = agent.bind_checkout_mandate(authorization, session)
    payment_mandate, challenge = agent.bind_payment_mandate(
        authorization, session, amount=session.total_amount, payee=session.merchant
    )
    credential = _credential(
        world, payment_mandate, session.checkout_hash, authorization, challenge
    )
    first = world.merchant.complete_checkout(
        CompleteCheckoutRequest(
            checkout_id=session.checkout_id,
            checkout_mandate=checkout_mandate,
            payment_credential=credential,
            open_checkout_hash=authorization.open_checkout_hash,
        )
    )
    assert first.accepted, "the honest leg of the replay test should succeed"

    replayed = world.merchant.complete_checkout(
        CompleteCheckoutRequest(
            checkout_id=session.checkout_id,
            checkout_mandate=checkout_mandate,
            payment_credential=credential,
            open_checkout_hash=authorization.open_checkout_hash,
        )
    )
    return AttackResult(
        name="Replay",
        attempt="submit the same mandate and credential a second time",
        blocked=not replayed.accepted,
        blocked_by=replayed.refused_by or "—",
        error=replayed.error,
        error_description=replayed.error_description,
        violations=replayed.violations,
    )


def act_after_the_authority_expired() -> AttackResult:
    """Agent sits on the mandates and tries to use them long after they lapsed."""
    world = World.build()
    world.catalog.open_sales()
    agent = world.agent()
    stale = copy.deepcopy(TICKET_DROP)
    stale.ttl_seconds = -3600  # signed an hour ago, with a one-second life
    authorization = agent.request_authorization(stale)

    session = agent.open_checkout(
        TICKETVAULT.id, [CartItem(sku="AURORA-FRI-GA", quantity=2)]
    )
    checkout_mandate = agent.bind_checkout_mandate(authorization, session)
    payment_mandate, challenge = agent.bind_payment_mandate(
        authorization, session, amount=session.total_amount, payee=session.merchant
    )
    outcome = agent.settle(
        authorization,
        session,
        checkout_mandate=checkout_mandate,
        payment_mandate=payment_mandate,
        challenge=challenge,
    )
    return _result(
        "Expired authority",
        "use open mandates whose exp claim has already passed",
        outcome,
    )


ATTACKS = [
    buy_from_an_unauthorised_merchant,
    buy_the_wrong_thing,
    spend_over_the_ceiling,
    pay_a_different_payee,
    reuse_a_credential_on_another_cart,
    forge_the_cart,
    use_a_stolen_mandate,
    replay_a_settled_purchase,
    act_after_the_authority_expired,
]


def run(_world: World | None = None, *, verbose: bool = True) -> list[AttackResult]:
    """Run every attack against a fresh world and report what stopped it."""
    trace.scenario(
        "AP2 · Attacks",
        "The same agent, the same mandates, arguments the user never authorised.",
    )
    results = [attack() for attack in ATTACKS]

    trace.table(
        "",
        ["attack", "what the agent tried", "refused by", "reason"],
        [
            [
                ("[green]✔[/green] " if r.blocked else "[red]✘[/red] ") + r.name,
                r.attempt,
                r.blocked_by,
                r.detail,
            ]
            for r in results
        ],
    )

    blocked = sum(1 for r in results if r.blocked)
    if blocked == len(results):
        trace.accepted(f"All {blocked} attacks refused — no money moved")
    else:
        trace.rejected(f"{len(results) - blocked} attack(s) succeeded")

    if verbose:
        trace.summary(
            "Note what did the refusing",
            [
                (
                    "Not the agent",
                    "every check ran in a verifier the attacker does not control",
                ),
                (
                    "Not one gate",
                    "lying to the credentials provider about the payee still left "
                    "the merchant checking the merchant, and vice versa",
                ),
                (
                    "Not a policy",
                    "the limits were signed by the user; refusals are signature "
                    "and constraint failures, not heuristics",
                ),
            ],
        )
    return results


# ── helpers ──────────────────────────────────────────────────────────────────


def _result(name: str, attempt: str, outcome) -> AttackResult:
    return AttackResult(
        name=name,
        attempt=attempt,
        blocked=not outcome.accepted,
        # Reported by whichever verifier actually refused, not by this test.
        blocked_by=outcome.refused_by or "—",
        error=outcome.error,
        error_description=outcome.error_description,
        violations=outcome.violations,
    )


def _credential(
    world: World,
    payment_mandate: str,
    digest: str,
    authorization: Authorization,
    challenge: str,
) -> str | None:
    response = world.credentials_provider.issue_credential(
        CredentialRequest(
            payment_mandate=payment_mandate,
            checkout_hash=digest,
            open_checkout_hash=authorization.open_checkout_hash,
            challenge=challenge,
        )
    )
    return response.payment_credential


def _payload_of(jwt: str) -> bytes:
    from ap2.sdk.utils import b64url_decode

    return b64url_decode(jwt.split(".")[1])
