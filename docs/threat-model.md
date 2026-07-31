# Threat model

AP2's starting assumption is that the shopping agent is the weakest link: driven
by a model, exposed to untrusted web content, and possibly hostile outright. The
protocol's job is to make that acceptable.

`ap2-demo attacks` runs nine attacks against the real roles. Each reuses the
*same* open mandates the user signed and the *same* agent methods as the honest
flow — only the arguments differ. Nothing is stubbed, and no verifier is told an
attack is coming.

---

## What gets refused, and by whom

| # | The agent tries to… | Refused by | Because |
|---|---|---|---|
| 1 | buy the same tickets from ScalperX, while claiming TicketVault as the payee | **Merchant** | `checkout.allowed_merchants` — the payee lie satisfies the credentials provider, but the merchant checks the merchant inside its *own* signed Checkout |
| 2 | buy tour hoodies instead of the tickets asked for | **Merchant** | `checkout.line_items` — no acceptable item matches |
| 3 | upgrade to VIP, blowing past the $400 ceiling | **Credentials Provider** | `payment.amount_range` |
| 4 | keep the cart honest but redirect the money to ScalperX | **Credentials Provider** | `payment.allowed_payees` |
| 5 | settle a pricier cart with a credential minted for a cheaper one | **Payment Processor** | the credential is scoped to one `checkout_hash` |
| 6 | re-sign the cart at a tenth of the price with the agent's own key | **Merchant** | `checkout_hash` no longer matches the cart the merchant issued |
| 7 | use the user's open mandates from an agent whose key they never endorsed | **Credentials Provider** | the Key Binding JWT is signed by a key that isn't in `cnf` |
| 8 | submit the same mandate and credential a second time | **Merchant** | the checkout is already complete; the challenge is spent |
| 9 | use open mandates whose `exp` has passed | **Credentials Provider** | chain verification enforces expiry |

Three things about that table matter more than the individual rows.

**Nothing in it runs inside the agent.** Every check happens in a process the
attacker does not control. An agent that skipped its own validation would change
nothing.

**No single gate is load-bearing.** Attack 1 is the demonstration: lying to the
credentials provider about the payee gets past it cleanly, because the
credentials provider is looking at a claim the agent controls. The merchant then
checks a *different* fact — the merchant identity inside a JWT the merchant
itself signed — and refuses. Compromising one verifier does not buy the whole
transaction.

**These are signature and constraint failures, not heuristics.** No fraud score,
no anomaly detection, no policy engine that a novel attack might slip past. The
user signed a set of limits; the closed mandate either falls inside them or it
does not.

---

## What AP2 does not protect against

Being clear about this is more useful than the table above.

**A user who approves a bad screen.** The Trusted Surface is the root of the
whole trust chain. If it renders "Total: $40.00" and signs a mandate for
$400.00, every downstream verifier will faithfully enforce the $400.00. This is
why the spec forbids the surface from being agentic, and why
`test_the_consent_screen_shows_the_real_amount` exists in this repo.

**A compromised Trusted Agent Provider.** In the model implemented here,
verifiers trust the agent provider's signing key. Whoever holds that key can mint
authorisation for anything. The user-credential model (OpenID4VP, key on the
user's device) moves that root of trust but does not remove it.

**Prompt injection into the constraints.** If an attacker can influence what the
agent proposes *before* the consent screen, they influence what the user is asked
to approve. AP2 narrows this to "the user must be shown, and must approve, the
malicious limits" — a much smaller attack surface than "the agent has the card
number", but not zero. It is precisely why
[`planner.py`](../src/ap2_demo/planner.py) has the model draft constraints and a
human approve them, rather than letting the model authorise anything.

**Merchant fraud.** AP2 proves the merchant signed a cart and the user approved
it. It says nothing about whether the goods arrive.

**Anything after settlement.** Chargebacks, refunds, and reversals are the rail's
concern. AP2 supplies the evidence a dispute is decided on; it does not decide it.

**Revocation.** There is no revocation mechanism in v0.2. An open mandate is live
until its `exp`, which is why the spec recommends the shortest window that lets
the agent finish, and why this demo defaults to 15 minutes.

---

## Double-spend, and where the spec leans on the agent

The spec asks agents not to present overlapping open mandates before receiving a
rejection receipt — a requirement placed on the one component AP2 otherwise
assumes is hostile. A hostile agent simply ignores it.

Real prevention has to live on the verifier. This demo does three things:

- the merchant marks a checkout session complete and refuses a second settlement;
- the credentials provider refuses a second credential for the same
  `checkout_hash`;
- [`UsageLedger`](../src/ap2_demo/verification.py) accumulates spend per open
  mandate, so `payment.budget` and `payment.agent_recurrence` are evaluated
  against what has actually been spent rather than against a single transaction
  in isolation.

That last one is the piece most easily overlooked: a mandate saying "up to $400 a
month" is meaningless unless the verifier remembers the month.

---

## Adding an attack

`scenarios/attacks.py` — write a function returning an `AttackResult`, add it to
`ATTACKS`, and add its expected refuser to the map in
`tests/test_attacks.py::test_each_attack_is_caught_by_the_intended_verifier`.
That test pins *which* check fires, so a change that quietly moves enforcement to
a different role shows up as a failure rather than a pass.
