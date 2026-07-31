# Architecture

## Module map

Each AP2 role is a plain Python object with no transport in it. Everything else
is wiring.

```
src/ap2_demo/
├── config.py          role identities, ports, key ids, and TRUSTED_PEERS —
│                      the policy of who accepts signatures from whom
├── keys.py            ES256 key ring + trust stores (local and JWKS-backed)
├── protocol.py        the hashes, challenges, and Checkout construction that
│                      every AP2 deployment ends up writing
├── verification.py    the verifier checklists, shared by all roles
├── messages.py        wire messages — used by both transports
├── intent.py          the user's delegation, in a form that maps to constraints
├── catalog.py         three merchants with overlapping inventory
├── trace.py           the terminal walkthrough
├── planner.py         optional: natural language → constraints, via Claude
├── roles/
│   ├── trusted_surface.py       signs mandates after showing a consent screen
│   ├── merchant.py              signs the cart; verifies the Checkout Mandate
│   ├── credentials_provider.py  verifies the Payment Mandate; mints a credential
│   ├── payment_processor.py     re-verifies everything; settles
│   └── shopping_agent.py        orchestrates; verifies nothing
├── world.py           in-process wiring (World) and HTTP wiring (RemoteWorld)
├── transport.py       httpx clients satisfying the same ports
├── service.py         a FastAPI app per role
├── cli.py             ap2-demo
└── scenarios/         the three runnable demonstrations
```

`ports.py` declares what the agent needs from each peer. The in-process role
objects and the httpx clients both satisfy it, which is why a scenario runs
unchanged in either mode.

---

## Human-present flow

```mermaid
sequenceDiagram
    autonumber
    actor User
    participant SA as Shopping Agent
    participant TS as Trusted Surface
    participant M as Merchant
    participant CP as Credentials Provider
    participant MPP as Payment Processor

    User->>SA: "buy these two hoodies"
    SA->>M: create checkout
    M-->>SA: merchant-signed Checkout JWT + challenge
    SA->>TS: Checkout + Payment Mandate content
    TS->>User: consent screen (items, total, instrument)
    User-->>TS: approve
    TS-->>SA: two closed mandates, user-signed
    SA->>CP: Payment Mandate
    Note over CP: verify signature<br/>transaction_id == checkout digest
    CP-->>SA: credential scoped to this checkout
    SA->>M: Checkout Mandate + credential
    Note over M: verify signature<br/>checkout_hash == its own cart
    M->>MPP: authorise
    Note over MPP: re-verify the embedded<br/>Payment Mandate
    MPP-->>M: Payment Receipt
    M-->>SA: Checkout Receipt
```

## Human-not-present flow

```mermaid
sequenceDiagram
    autonumber
    actor User
    participant SA as Shopping Agent
    participant TS as Trusted Surface
    participant M as Merchant
    participant CP as Credentials Provider
    participant MPP as Payment Processor

    rect rgb(238, 242, 255)
    Note over User,TS: Phase 1a — human present
    User->>SA: "two GA tickets, Fri or Sat, under $400"
    SA->>TS: open mandate content + agent public key
    TS->>User: consent screen (limits, not a cart)
    User-->>TS: approve
    TS-->>SA: open Checkout + open Payment Mandate,<br/>linked by digest
    User--xSA: leaves
    end

    rect rgb(255, 247, 237)
    Note over SA,MPP: Phase 1b + 2 — human not present
    SA->>M: create checkout (tickets are now on sale)
    M-->>SA: Checkout JWT + challenge
    Note over SA: signs a closed Checkout Mandate<br/>with its own key, key-bound to the challenge
    SA->>CP: challenge?
    CP-->>SA: nonce
    Note over SA: signs a closed Payment Mandate,<br/>key-bound to that nonce
    SA->>CP: open ~~ closed Payment Mandate
    Note over CP: walk chain → check cnf → evaluate<br/>amount_range, allowed_payees, instruments
    CP-->>SA: scoped credential
    SA->>M: open ~~ closed Checkout Mandate + credential
    Note over M: walk chain → evaluate<br/>line_items, allowed_merchants
    M->>MPP: authorise
    MPP-->>M: Payment Receipt
    M-->>SA: Checkout Receipt
    end
```

---

## Who verifies what

Straight from AP2 spec §Verification, and implemented in
[`verification.py`](../src/ap2_demo/verification.py):

| Role | Checks |
|---|---|
| **Merchant** | chain signature + key binding; `checkout_hash` equals the digest of the Checkout JWT *it* issued; every open-mandate constraint holds against the actual checkout; the embedded `checkout_jwt` re-hashes to the claimed value |
| **Credentials Provider** | chain signature + key binding; `transaction_id` equals the checkout digest being paid for; every payment constraint holds; the instrument is enrolled; the challenge is unspent |
| **Payment Processor** | the credential's signature, `aud`, and expiry; that it is scoped to *this* checkout; the Payment Mandate sealed inside it, re-verified from scratch; the amount charged equals the amount authorised |

The processor deliberately re-verifies what the credentials provider already
checked. It is handed the credential by the *merchant*, and it trusts neither the
merchant nor the agent.

---

## Trust boundaries

`TRUSTED_PEERS` in [`config.py`](../src/ap2_demo/config.py) says who accepts
signatures from whom:

```
Merchant             ← Trusted Surface
Credentials Provider ← Trusted Surface
Payment Processor    ← Trusted Surface, Credentials Provider
Shopping Agent       ← Merchant, Payment Processor, Credentials Provider (receipts only)
Trusted Surface      ← nobody (it only signs)
```

Handing every role a copy of every key would make the demo pass just as often
while deleting the property being demonstrated, so
`test_verifiers_do_not_hold_each_others_keys` asserts the merchant does *not*
hold the credentials provider's key.

---

## Running as five processes

`ap2-demo serve` starts four uvicorn processes (the agent is the CLI). Each loads
exactly one private key from `.ap2-keys/` and discovers peers' public keys over
JWKS on first use — so they can start in any order.

| Role | Port | Endpoints |
|---|---|---|
| Trusted Surface | 8011 | `POST /mandates/direct`, `POST /mandates/autonomous`, `GET /consent-log` |
| Merchant | 8012 | `GET /products`, `POST /checkouts`, `POST /checkouts/complete`, `POST /inventory/open-sales` |
| Credentials Provider | 8013 | `GET /instruments`, `POST /challenges`, `POST /credentials` |
| Payment Processor | 8014 | `POST /payments` |

All four also serve `GET /.well-known/jwks.json` and `GET /healthz`, and expose
OpenAPI docs at `/docs`.

```bash
ap2-demo serve
ap2-demo human-not-present --transport http
```

`tests/test_services.py` runs the whole scenario this way, which is what makes
the boundaries real: the merchant process cannot forge a mandate because the
Trusted Surface's private key is in a different process.

---

## What is real and what is simulated

**Real** — everything AP2 specifies:

- ES256 SD-JWT mandates, minted and verified by Google's own
  [`ap2` SDK](https://github.com/google-agentic-commerce/AP2), pinned to a commit
- Key Binding JWTs and `~~` delegation chains
- Constraint evaluation, including the max-flow line-item matcher
- Merchant-signed UCP Checkout objects and hash binding
- Signed receipts on success *and* failure, bound by mandate digest
- Independent trust stores and JWKS discovery

**Simulated** — everything outside AP2's scope:

- Settlement. The processor records a `Settlement` and signs a receipt; no rail
  is contacted. AP2 produces the authorisation record; the rail moves the money.
- The consent screen is rendered as a terminal table, not a hardware-backed
  surface with biometrics. The `risk_data` claim carries what a real one would
  have collected.
- Trust in the Trusted Surface's key is configured, not established via
  OpenID4VP or a certificate chain.
- The catalog, inventory, and ticket drop are in-memory.
