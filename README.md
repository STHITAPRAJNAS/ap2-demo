# ap2-demo

A runnable proof-of-concept of **AP2 v0.2**, Google's Agent Payments Protocol —
five roles, real ES256 SD-JWT mandates, and an agent that gets caught when it
misbehaves.

Built on Google's own [`ap2` reference SDK](https://github.com/google-agentic-commerce/AP2),
pinned to a commit. This repository does not re-implement the protocol: mandate
minting, delegation chains, and constraint evaluation all run through upstream.

```bash
pip install -e .
ap2-demo all
```

No API keys. No accounts. No network. Three scenarios, ~15 seconds.

---

## Why AP2 exists

When an agent checks out on your behalf, the merchant is holding a transaction it
cannot reason about. Did a human authorise this? *This* cart, at *this* price,
from *this* merchant? And when it's disputed in three months, who can prove what?

"The agent had the card number" answers none of those. AP2's answer is to make
the authorisation a signed document, and to make every party that touches the
transaction verify it independently. It does not move money — it produces the
non-repudiable record that a card, bank, or stablecoin rail settles against.

---

## The three scenarios

### 1. Human present — `ap2-demo human-present`

The user sees the actual cart and approves it. Their signature lands on the
closed Checkout and Payment Mandates, which commit to the merchant's own signed
cart by hash. Afterwards the merchant can prove a human approved *this cart*, and
the processor can prove the same human approved *this amount* to *this payee*.

### 2. Human not present — `ap2-demo human-not-present`

The interesting one. Limited-release tickets go on sale at 3am. Instead of
approving a cart, the user approves **limits**:

```
Trusted Surface · Let your agent buy this without you
  Task                    Two GA tickets to Aurora Nine, Friday or Saturday
  2 × any of              Aurora Nine · Fri · GA or Aurora Nine · Sat · GA
  Only from               TicketVault, LiveNode
  Spend at most           $400.00
  Pay with                Visa ····4444
  Authority expires in    15 min
```

Those become AP2 *open mandates* — constraints plus a `cnf` claim naming the
agent's public key. The user goes to bed. When the drop opens the agent picks the
cheapest compliant cart, signs the closed mandates itself via a Key Binding JWT,
and presents both halves of the chain. The merchant and the credentials provider
each verify that the closed mandate falls inside what the user signed.

The user's authorisation is enforced by parties who were never in the room.

### 3. Attacks — `ap2-demo attacks`

The same agent, the same mandates, arguments the user never authorised:

```
attack                   what the agent tried              refused by            reason
✔ Unauthorised merchant  buy from ScalperX at $380.00      Merchant              Merchant ScalperX not in allowed list
✔ Substituted item       buy hoodies, not the tickets      Merchant              Item TOUR-HOODIE-L not in any requirement's acceptable items
✔ Over the ceiling       charge $840 on a $400 mandate     Credentials Provider  Amount 84000 exceeds maximum 40000
✔ Redirected payee       pay ScalperX for a TicketVault cart  Credentials Provider  Payee ScalperX not in allowed list
✔ Credential re-use      spend a $330 credential on $344   Payment Processor     Credential checkout_hash mismatch
✔ Forged cart            re-sign the cart at 1/10th price  Merchant              Checkout checkout_hash mismatch
✔ Stolen mandate         use mandates from an unendorsed key  Credentials Provider  InvalidJWSSignature
✔ Replay                 submit the same proof twice       Merchant              checkout is already complete
✔ Expired authority      use mandates past their exp       Credentials Provider  Token 0 expired

All 9 attacks refused — no money moved
```

Three things matter more than the individual rows:

- **Nothing here runs inside the agent.** Every check happens in a process the
  attacker doesn't control.
- **No single gate is load-bearing.** Attack 1 lies to the credentials provider
  about the payee and gets past it — then the merchant checks a *different* fact,
  the merchant identity inside a JWT it signed itself, and refuses.
- **These are signature and constraint failures, not heuristics.** No fraud
  score to slip past. The user signed limits; the mandate is inside them or it
  isn't.

---

## Running it as five services

The roles are transport-free objects, so the same scenarios run either
in-process or as separate uvicorn processes:

```bash
ap2-demo serve                                    # 4 processes, 4 private keys
ap2-demo human-not-present --transport http
```

Each service loads exactly one private key and discovers the others over
`/.well-known/jwks.json`. This is what makes the trust boundaries real rather
than notional — the merchant process *cannot* forge a mandate, because the
Trusted Surface's key is in a different process. `tests/test_services.py` runs
the full scenario this way.

---

## The protocol, briefly

Five roles. One of them is assumed hostile:

| Role | Holds | Verifies |
|---|---|---|
| **Shopping Agent** | its own key | nothing — the spec expects it to be an LLM, therefore a potential attacker |
| **Trusted Surface** | the signing key | nothing — it *is* the authorisation. The spec forbids it from being agentic |
| **Merchant** | the cart | that a human approved *this cart* |
| **Credentials Provider** | payment instruments | that a human approved *this payment* |
| **Merchant Payment Processor** | the rail | that the credential is scoped to *this checkout* |

Two mandates, each with an open and a closed form:

| | `mandate.checkout.1` | `mandate.payment.1` |
|---|---|---|
| Proves | a human approved this cart | a human approved this payment |
| Verified by | Merchant | Credentials Provider → Processor |
| Key field | `checkout_hash` | `transaction_id` |

**`transaction_id` is the same digest as `checkout_hash`.** That one shared value
is the load-bearing part of the protocol: it is what stops an agent getting a
payment authorised for one cart and spending it on another.

Mandates are SD-JWTs (RFC 9901) signed with ES256 and chained per the Delegate
SD-JWT draft. On the wire an autonomous presentation looks like:

```
<issuer-jwt>~<disclosure>~<disclosure>~~<issuer-jwt>~<disclosure>~<kb-jwt>
└──────── open mandate, user-signed ────┘└──── closed mandate, agent-signed ───┘
```

Full treatment in **[docs/protocol-primer.md](docs/protocol-primer.md)** —
including the constraint catalogue, receipts, and what v0.2 changed from the
three-mandate model announced in September 2025.

---

## Optional: let a model draft the limits

Everything above runs without an API key. With one, the shopping agent gets a
natural-language front door:

```bash
pip install -e ".[llm]"
export ANTHROPIC_API_KEY=...
ap2-demo human-not-present --ask "two general admission tickets to Aurora Nine, under $400"
```

The model does exactly one thing: it drafts constraints. It never signs
anything, never touches a key, and never talks to the credentials provider. Its
draft goes to the Trusted Surface, a human reads it, and only then is it signed.
If it hallucinates a SKU or picks a budget the user never agreed to, that shows
up on the consent screen — and the verifiers still hold the agent to whatever
was actually signed.

That is the argument for AP2 in one paragraph: the non-deterministic part is
allowed to be wrong, because it is not the part that is trusted.

---

## Repository layout

```
src/ap2_demo/
├── config.py          role identities, ports, and who trusts whose signatures
├── keys.py            ES256 key ring, trust stores, JWKS discovery
├── protocol.py        hashes, single-use challenges, Checkout construction
├── verification.py    the verifier checklists from AP2 spec §Verification
├── roles/             the five roles, transport-free
├── world.py           in-process wiring, and the HTTP equivalent
├── service.py         a FastAPI app per role
└── scenarios/         human_present · human_not_present · attacks

docs/
├── protocol-primer.md   AP2 v0.2 explained, with the parts that are still open
├── architecture.md      sequence diagrams, endpoints, real vs simulated
└── threat-model.md      every attack, and what AP2 does *not* protect against
```

Development:

```bash
pip install -e ".[dev]"
pytest          # 35 tests, including the four-process HTTP run
ruff check src tests
```

---

## What's real, and what isn't

**Real** — everything AP2 specifies. ES256 SD-JWT mandates minted and verified by
Google's SDK; Key Binding JWTs and `~~` delegation chains; constraint evaluation
including the max-flow line-item matcher; merchant-signed UCP Checkout objects
and hash binding; signed receipts on success *and* failure; independent trust
stores.

**Simulated** — everything outside AP2's scope. Settlement records a payment and
signs a receipt without contacting a rail (AP2 produces the authorisation record;
the rail moves the money). The consent screen is a terminal table, not a
hardware-backed surface with biometrics. Trust in the Trusted Surface's key is
configured rather than established via OpenID4VP. The catalog and the ticket drop
are in memory.

This is a proof of concept for understanding and demonstrating the protocol —
not a payment system. See
[docs/threat-model.md](docs/threat-model.md#what-ap2-does-not-protect-against)
before treating it as one.

---

## Where AP2 is

Announced September 2025 with 60+ payments and commerce partners. v0.2 reworked
the original Intent / Cart / Payment mandates into the open/closed model this
repo implements. In 2026 Google
[contributed AP2 to the FIDO Alliance](https://fidoalliance.org/fido-alliance-to-develop-standards-for-trusted-ai-agent-interactions/),
whose Payments Technical Working Group (chaired by Mastercard and Visa) is
developing it alongside Mastercard's Verifiable Intent framework — so the trust
layer for agentic payments is heading somewhere no single vendor owns.

AP2 is a security layer *inside* a commerce protocol, not a commerce protocol
itself. It is designed to sit inside the
[Universal Commerce Protocol](https://ucp.dev) — the `checkout_jwt` here carries
a UCP `Checkout` object — with [A2A](https://a2a-protocol.org) as the usual
agent-to-agent transport.

- [ap2-protocol.org](https://ap2-protocol.org) — the specification
- [google-agentic-commerce/AP2](https://github.com/google-agentic-commerce/AP2) — reference SDK and samples
- [RFC 9901](https://datatracker.ietf.org/doc/rfc9901/) — SD-JWT
- [RFC 7800](https://datatracker.ietf.org/doc/html/rfc7800) — the `cnf` claim

---

## License

Apache 2.0, matching the upstream AP2 project. See [LICENSE](LICENSE).
