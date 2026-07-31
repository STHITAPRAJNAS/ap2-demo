"""Optional: turn a sentence into a set of AP2 constraints, using Claude.

Everything else in this repo runs without an API key. This module exists because
the interesting question in agentic payments is not "can a model shop for you" —
it plainly can — but *what happens to the model's judgement before money moves*.

Here the model does exactly one thing: it drafts constraints. It never signs
anything, never touches a key, and never talks to the credentials provider. Its
draft goes to the Trusted Surface, a human reads it, and only then is it signed.
If the model hallucinates a SKU, invents a merchant, or picks a budget the user
never agreed to, the user sees that on the consent screen — and if they approve
it anyway, the verifiers still hold the agent to whatever was signed.

That is the whole argument for AP2 in one file: the non-deterministic part is
allowed to be wrong, because it is not the part that is trusted.

Enable with::

    pip install -e ".[llm]"
    export ANTHROPIC_API_KEY=...
    ap2-demo human-not-present --ask "two GA tickets to Aurora Nine, under $400"
"""

from __future__ import annotations

import os

from pydantic import BaseModel, Field

from ap2_demo.catalog import Catalog
from ap2_demo.config import DEFAULT_CURRENCY, OPEN_MANDATE_TTL_SECONDS
from ap2_demo.intent import LineRequirement, ShoppingIntent

MODEL = "claude-opus-5"


class MissingLLMSupport(RuntimeError):
    """The optional ``llm`` extra or an API key is not available."""


class IntentDraft(BaseModel):
    """The constrained shape the model is allowed to answer in."""

    description: str = Field(
        description="One line restating the task, shown to the user for approval."
    )
    acceptable_skus: list[str] = Field(
        description="SKUs from the catalog that would satisfy the request. "
        "Only SKUs that appear in the catalog are valid."
    )
    quantity: int = Field(description="How many of the item the user wants.")
    allowed_merchant_ids: list[str] = Field(
        description="Merchant ids the user is willing to buy from."
    )
    max_total: int = Field(
        description="Ceiling for the whole purchase in cents, e.g. 40000 for $400."
    )


SYSTEM = """You turn a shopping request into machine-checkable purchase limits \
for the Agent Payments Protocol.

A human will read your output on a confirmation screen and approve or reject it, \
and independent verifiers will hold the buying agent to it. So: never widen the \
request beyond what was asked, never invent a SKU or merchant id that is not in \
the catalog, and when the user gives no explicit budget, set max_total to the \
cheapest catalog combination that satisfies them — not to a round number."""


def parse_intent(
    request: str,
    catalog: Catalog,
    *,
    instrument_id: str | None = None,
    model: str = MODEL,
) -> ShoppingIntent:
    """Draft an intent from natural language. Raises if the extra is missing."""
    try:
        import anthropic
    except ImportError as exc:  # pragma: no cover - depends on install extras
        raise MissingLLMSupport(
            'natural-language intents need the optional extra: pip install -e ".[llm]"'
        ) from exc
    if not os.environ.get("ANTHROPIC_API_KEY"):
        raise MissingLLMSupport("set ANTHROPIC_API_KEY to use --ask")

    client = anthropic.Anthropic()
    response = client.messages.parse(
        model=model,
        max_tokens=2048,
        system=SYSTEM,
        messages=[
            {
                "role": "user",
                "content": f"Catalog:\n{_render(catalog)}\n\nRequest: {request}",
            }
        ],
        output_format=IntentDraft,
    )
    return _to_intent(response.parsed_output, catalog, instrument_id)


def _render(catalog: Catalog) -> str:
    return "\n".join(
        f"- sku={p.sku} merchant_id={p.merchant_id} price={p.price} title={p.title!r}"
        for p in catalog.search()
    )


def _to_intent(
    draft: IntentDraft, catalog: Catalog, instrument_id: str | None
) -> ShoppingIntent:
    """Validate the draft against the catalog before it goes near a signature.

    The model is not trusted to return real identifiers, so unknown SKUs and
    merchants are dropped here rather than being carried into a mandate the
    merchant would reject at verification time.
    """
    known_skus = {p.sku for p in catalog.search()}
    known_merchants = {p.merchant_id for p in catalog.search()}
    skus = [sku for sku in draft.acceptable_skus if sku in known_skus]
    merchants = [m for m in draft.allowed_merchant_ids if m in known_merchants]
    if not skus or not merchants:
        raise MissingLLMSupport(
            "the model produced no catalog-resolvable SKUs or merchants; "
            "try rephrasing the request"
        )

    return ShoppingIntent(
        description=draft.description,
        requirements=[
            LineRequirement(
                id="line_1",
                acceptable_skus=skus,
                quantity=max(1, draft.quantity),
            )
        ],
        allowed_merchant_ids=merchants,
        max_total=draft.max_total,
        currency=DEFAULT_CURRENCY,
        instrument_id=instrument_id,
        ttl_seconds=OPEN_MANDATE_TTL_SECONDS,
    )
