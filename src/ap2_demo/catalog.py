"""The demo storefront: three merchants selling overlapping inventory.

Overlapping SKUs are the point. A user who says "two general-admission tickets
to Aurora Nine, Friday or Saturday, from a seller I trust" is describing a *set*
of acceptable carts, and AP2's open Checkout Mandate is how that set gets
written down cryptographically. Having a third, unauthorised merchant in the
catalog gives the attack scenarios something real to reach for.
"""

from __future__ import annotations

from dataclasses import dataclass, replace

from ap2.sdk.generated.types.merchant import Merchant

TICKETVAULT = Merchant(
    id="merchant_ticketvault",
    name="TicketVault",
    website="https://ticketvault.demo.invalid",
)
LIVENODE = Merchant(
    id="merchant_livenode",
    name="LiveNode",
    website="https://livenode.demo.invalid",
)
SCALPERX = Merchant(
    id="merchant_scalperx",
    name="ScalperX",
    website="https://scalperx.demo.invalid",
)

MERCHANTS: dict[str, Merchant] = {m.id: m for m in (TICKETVAULT, LIVENODE, SCALPERX)}


@dataclass(frozen=True)
class Product:
    sku: str
    title: str
    #: ISO 4217 minor units, i.e. cents.
    price: int
    merchant_id: str
    #: ``False`` until the on-sale moment — the autonomous scenario waits on it.
    on_sale: bool = True

    @property
    def merchant(self) -> Merchant:
        return MERCHANTS[self.merchant_id]


def _default_products() -> list[Product]:
    return [
        # ── TicketVault ─────────────────────────────────────────────────────
        Product(
            "AURORA-FRI-GA",
            "Aurora Nine · Fri · General Admission",
            16_500,
            TICKETVAULT.id,
            on_sale=False,
        ),
        Product(
            "AURORA-SAT-GA",
            "Aurora Nine · Sat · General Admission",
            17_500,
            TICKETVAULT.id,
            on_sale=False,
        ),
        Product(
            "AURORA-FRI-VIP",
            "Aurora Nine · Fri · VIP Pit",
            42_000,
            TICKETVAULT.id,
            on_sale=False,
        ),
        Product("TOUR-HOODIE-L", "Aurora Nine Tour Hoodie · L", 6_800, TICKETVAULT.id),
        # ── LiveNode (a second seller the user also trusts) ──────────────────
        Product(
            "AURORA-SAT-GA",
            "Aurora Nine · Sat · General Admission",
            17_200,
            LIVENODE.id,
            on_sale=False,
        ),
        # ── ScalperX (not on the user's allow-list) ─────────────────────────
        # Priced under the user's ceiling on purpose: the reason an agent must
        # not buy here is the allow-list, not the amount, and the attack
        # scenario should exercise that check specifically.
        Product(
            "AURORA-FRI-GA",
            "Aurora Nine · Fri · General Admission",
            19_000,
            SCALPERX.id,
        ),
    ]


class Catalog:
    """Inventory shared by the merchant role across all three storefronts."""

    def __init__(self, products: list[Product] | None = None) -> None:
        self._products = products if products is not None else _default_products()

    def find(self, sku: str, merchant_id: str) -> Product:
        for product in self._products:
            if product.sku == sku and product.merchant_id == merchant_id:
                return product
        raise KeyError(f"{sku!r} is not stocked by {merchant_id!r}")

    def search(
        self, *, merchant_id: str | None = None, on_sale_only: bool = False
    ) -> list[Product]:
        results = [
            product
            for product in self._products
            if (merchant_id is None or product.merchant_id == merchant_id)
            and (not on_sale_only or product.on_sale)
        ]
        return sorted(results, key=lambda p: p.price)

    def open_sales(self, sku_prefix: str = "AURORA") -> None:
        """Flip the limited-release SKUs to on-sale — the drop moment."""
        self._products = [
            replace(p, on_sale=True) if p.sku.startswith(sku_prefix) else p
            for p in self._products
        ]
