# AP2 v0.2 in one sitting

A short, opinionated tour of the protocol this repository implements. The
authoritative text is [ap2-protocol.org](https://ap2-protocol.org) and the
[`google-agentic-commerce/AP2`](https://github.com/google-agentic-commerce/AP2)
repository; this page exists so you can read the code without reading the spec
first.

---

## The problem

Card networks, bank rails, and every fraud model built on top of them assume a
human is at the keyboard. When an agent checks out instead, the merchant is
holding a transaction with no way to answer three questions:

1. **Did a human actually authorise this?**
2. **Did they authorise *this cart*, at *this price*, from *this merchant*?**
3. **When it's disputed in three months, who can prove what?**

"The agent had the user's card number" answers none of them. AP2's answer is to
make the authorisation itself a signed, verifiable document, and to make every
party that touches the transaction check it independently.

Note what AP2 does *not* do: it does not move money. It produces a
non-repudiable record that a payment was authorised, which a card network, a
bank transfer, or a stablecoin rail can then settle against.

---

## Five roles

| Role | Holds | Verifies |
|---|---|---|
| **Shopping Agent** | its own signing key | nothing |
| **Trusted Surface** | the signing key that authorises mandates | nothing — it *is* the authorisation |
| **Merchant** | the cart | that a human approved *this cart* |
| **Credentials Provider** | the user's payment instruments | that a human approved *this payment* |
| **Merchant Payment Processor** | the rail | that the credential is scoped to *this checkout* |

One company may play several of these. Keeping them apart is what makes the
trust boundaries visible.

The spec draws one hard line through the middle of that table. The Shopping
Agent is **expected to be agentic** — driven by a model, therefore
non-deterministic, therefore a potential attacker. The Trusted Surface **MUST NOT
be**: no LLM may sit between what the user sees and what gets signed. Everything
else in AP2 follows from taking that seriously.

---

## Two mandates

AP2 v0.2 defines exactly two mandate types. (The three-mandate Intent / Cart /
Payment model from the September 2025 announcement was reworked: what was the
Intent Mandate is now the *open* form of each mandate, carrying constraints.)

### Checkout Mandate — `mandate.checkout.1`

Proof that a human approved a specific cart. Presented by the agent, verified by
the merchant.

```json
{
  "vct": "mandate.checkout.1",
  "checkout_jwt": "<the merchant's own signed Checkout, base64url>",
  "checkout_hash": "NivWhuqfzcvZNapvIEJ2-3tsdQLkiuIcye2g46WVgX8"
}
```

The merchant signs the cart itself, so at dispute time the contents are provably
the merchant's, not something the agent composed. The mandate commits to it by
hash.

### Payment Mandate — `mandate.payment.1`

Proof that the same human approved a specific payment. Presented by the agent,
verified by the credentials provider, the network, and the processor.

```json
{
  "vct": "mandate.payment.1",
  "transaction_id": "NivWhuqfzcvZNapvIEJ2-3tsdQLkiuIcye2g46WVgX8",
  "payee": { "id": "merchant_ticketvault", "name": "TicketVault" },
  "payment_amount": { "amount": 33000, "currency": "USD" },
  "payment_instrument": { "id": "pi_card_visa_4444", "type": "card" }
}
```

**`transaction_id` is the same digest as `checkout_hash`.** That one shared value
is the load-bearing part of the whole protocol: it is what stops an agent from
getting a payment authorised for one cart and spending it on another. Amounts are
ISO 4217 minor units — `33000` is $330.00.

---

## Open and closed

Each mandate has two states.

**Closed** means bound to one transaction. This is what a verifier always
receives, in both modes.

**Open** means not yet bound: a set of *constraints* on what a valid closed
mandate may contain, plus a `cnf` claim (RFC 7800) naming the agent's public key.
Without that `cnf`, an open mandate would be a bearer token — anyone who
intercepted it could bind it to a checkout of their choosing.

This is how AP2 handles the human-not-present case. Rather than inventing a
weaker kind of authorisation, it moves the human's signature *earlier* and widens
its scope from one purchase to a set of acceptable ones.

### Constraints

| Constraint | On | Says |
|---|---|---|
| `checkout.line_items` | Checkout | which SKUs, and how many, may fill each slot |
| `checkout.allowed_merchants` | Checkout | which merchants may be bought from |
| `payment.amount_range` | Payment | the ceiling (and optional floor) |
| `payment.allowed_payees` | Payment | who may be paid |
| `payment.allowed_payment_instruments` | Payment | which card or account |
| `payment.reference` | Payment | which open Checkout Mandate this is paired with |
| `payment.agent_recurrence` | Payment | how often the agent may reuse this |
| `payment.budget` | Payment | total spend across those recurrences |
| `payment.execution_date` | Payment | the valid execution window |

Unknown constraints **must fail evaluation**. A verifier that skipped a
constraint it didn't understand would silently widen the user's authorisation.

---

## The two modes

### Human present — `direct`

The user sees the actual cart and approves it. The Trusted Surface signs the
*closed* mandates directly. No `cnf`, no key binding, no constraints: the cart
itself was approved.

### Human not present — `autonomous`

1. The user approves **open** mandates carrying constraints and the agent's
   public key in `cnf`.
2. The user leaves.
3. The agent assembles a cart, then signs the **closed** mandates itself,
   proving possession of the endorsed key via a Key Binding JWT bound to the
   verifier's challenge (`aud` + `nonce`).
4. The agent presents the pair as a `~~`-joined delegation chain.
5. The verifier walks the chain, checks the key binding, then evaluates every
   constraint from the open mandate against the closed one.

The verifier always ends up holding a closed mandate. What differs is only who
signed it and what had to be checked to accept that signature.

---

## Cryptography

Mandates are **SD-JWTs** ([RFC 9901](https://datatracker.ietf.org/doc/rfc9901/))
signed with ES256, chained per the
[Delegate SD-JWT](https://github.com/GarethCOliver/gco-delegate-sd-jwt) draft. Two
properties earn the format its place:

- **Key binding** lets the agent prove possession of the user-endorsed key and
  bind that proof to one transaction, long after the user has gone.
- **Selective disclosure** lets the agent reveal only the parts of the
  authorisation a given verifier needs to evaluate, and withhold the rest.

The spec requires a *randomised* signature scheme (ECDSA, not Ed25519) so the
Checkout JWT hash cannot be attacked with precomputed tables.

A presentation on the wire looks like:

```
<issuer-jwt>~<disclosure>~<disclosure>~~<issuer-jwt>~<disclosure>~<kb-jwt>
└──────── open mandate, user-signed ────┘└──── closed mandate, agent-signed ────┘
```

---

## Receipts

Whether a verifier accepts or rejects, it **must** return a signed receipt.

```json
{
  "status": "Success",
  "iss": "https://demo-merchant.demo.invalid",
  "iat": 1785463899,
  "reference": "TfZfN0GpkMF5M6ac0l9nZMyYI2VfLrfr1oH0PHSJXfE",
  "order_id": "order_b11d6e7d0681"
}
```

`reference` is the hash of the closed mandate the verifier acted on — computed
over the *final* SD-JWT in the chain, so it stays stable no matter how many
delegation hops preceded it.

At dispute time, the Checkout Mandate + Checkout Receipt and the Payment Mandate
+ Payment Receipt are re-verified together, with every hash recomputed
independently from the documents themselves. What survives that is a
non-repudiable account of what the user saw and what each role did.

Error codes: `invalid_credential` (verification failed), `unresolved_constraint`
(a constraint failed or was unknown — a signal that the flow may fall back to
bringing the human in), `invalid_mandate` (valid but doesn't authorise this
action), `mandates_not_supported`.

---

## Where this fits

AP2 is a security layer inside a commerce protocol, not a commerce protocol
itself. Catalog browsing, cart assembly, and checkout APIs are out of scope — the
spec is explicitly designed to sit inside the
[Universal Commerce Protocol](https://ucp.dev), and AP2's `checkout_jwt` carries
a UCP `Checkout` object. Agent-to-agent transport is typically
[A2A](https://a2a-protocol.org).

Timeline, briefly: announced September 2025 with 60+ payments and commerce
partners; v0.2 reworked the mandate model into the open/closed form described
above; in 2026 Google
[contributed AP2 to the FIDO Alliance](https://fidoalliance.org/fido-alliance-to-develop-standards-for-trusted-ai-agent-interactions/),
where its Payments Technical Working Group is developing it alongside
Mastercard's Verifiable Intent framework.

---

## What the spec still leaves open

Worth knowing before anyone treats this as production-ready:

- **Agent identity is not solved by AP2.** How a verifier comes to trust a
  signing key is out of scope; this demo implements the spec's Trusted Agent
  Provider model, and the alternative (a user-held credential presented over
  OpenID4VP) is a different trust story with different failure modes.
- **Revocation is not specified.** An open mandate's `exp` is the only built-in
  bound. The spec's advice is to keep it as short as the task allows.
- **Double-spend prevention leans on the agent.** The spec says an agent MUST NOT
  present overlapping open mandates before receiving a rejection receipt — a
  requirement placed on the one component the protocol otherwise assumes is
  hostile. Verifier-side state (as in
  [`UsageLedger`](../src/ap2_demo/verification.py)) is what actually enforces it.
- **It has not been tested at card-network volume.**
