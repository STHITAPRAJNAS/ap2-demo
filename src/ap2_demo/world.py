"""Wires the five roles together for an in-process run.

Each role gets a trust store built from :data:`ap2_demo.config.TRUSTED_PEERS`,
so a verifier only ever accepts signatures from the keys it was configured with
— the merchant does not hold the credentials provider's key, and vice versa.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from ap2_demo.catalog import Catalog
from ap2_demo.config import ROLES, TRUSTED_PEERS, Role
from ap2_demo.keys import KeyRing, TrustStore
from ap2_demo.roles.credentials_provider import CredentialsProviderRole
from ap2_demo.roles.merchant import MerchantRole
from ap2_demo.roles.payment_processor import PaymentProcessorRole
from ap2_demo.roles.shopping_agent import EventFn, ShoppingAgent
from ap2_demo.roles.trusted_surface import ConsentFn, TrustedSurfaceRole, always_approve


def trust_store_for(role: Role, keyring: KeyRing) -> TrustStore:
    """The keys a given role is configured to accept signatures from."""
    store = TrustStore()
    for peer in TRUSTED_PEERS[role]:
        store.add(ROLES[peer].kid, keyring.public(peer))
    return store


@dataclass
class World:
    keyring: KeyRing
    catalog: Catalog
    merchant: MerchantRole
    credentials_provider: CredentialsProviderRole
    payment_processor: PaymentProcessorRole
    trusted_surface: TrustedSurfaceRole
    _agent_trust: TrustStore = field(default_factory=TrustStore)

    @classmethod
    def build(
        cls,
        *,
        keyring: KeyRing | None = None,
        catalog: Catalog | None = None,
        consent: ConsentFn = always_approve,
    ) -> World:
        keyring = keyring or KeyRing.ephemeral()
        catalog = catalog or Catalog()

        processor = PaymentProcessorRole(
            signing_key=keyring.private(Role.PAYMENT_PROCESSOR),
            kid=ROLES[Role.PAYMENT_PROCESSOR].kid,
            issuer=ROLES[Role.PAYMENT_PROCESSOR].issuer,
            trust_store=trust_store_for(Role.PAYMENT_PROCESSOR, keyring),
        )
        merchant = MerchantRole(
            signing_key=keyring.private(Role.MERCHANT),
            kid=ROLES[Role.MERCHANT].kid,
            issuer=ROLES[Role.MERCHANT].issuer,
            trust_store=trust_store_for(Role.MERCHANT, keyring),
            payment_processor=processor,
            catalog=catalog,
        )
        credentials_provider = CredentialsProviderRole(
            signing_key=keyring.private(Role.CREDENTIALS_PROVIDER),
            kid=ROLES[Role.CREDENTIALS_PROVIDER].kid,
            issuer=ROLES[Role.CREDENTIALS_PROVIDER].issuer,
            trust_store=trust_store_for(Role.CREDENTIALS_PROVIDER, keyring),
        )
        trusted_surface = TrustedSurfaceRole(
            signing_key=keyring.private(Role.TRUSTED_SURFACE),
            kid=ROLES[Role.TRUSTED_SURFACE].kid,
            consent=consent,
        )
        return cls(
            keyring=keyring,
            catalog=catalog,
            merchant=merchant,
            credentials_provider=credentials_provider,
            payment_processor=processor,
            trusted_surface=trusted_surface,
            _agent_trust=trust_store_for(Role.SHOPPING_AGENT, keyring),
        )

    @classmethod
    def from_disk(cls, directory: Path | str | None = None, **kwargs) -> World:
        return cls.build(keyring=KeyRing.load_or_create(directory), **kwargs)

    def agent(
        self,
        *,
        on_event: EventFn | None = None,
        signing_key=None,
    ) -> ShoppingAgent:
        """A shopping agent wired to the in-process roles.

        ``signing_key`` is overridable so a scenario can hand the agent a key
        the user never endorsed and watch the verifiers reject it.
        """
        return ShoppingAgent(
            signing_key=signing_key or self.keyring.private(Role.SHOPPING_AGENT),
            merchant=self.merchant,
            credentials_provider=self.credentials_provider,
            trusted_surface=self.trusted_surface,
            on_event=on_event or (lambda _kind, _data: None),
        )

    @property
    def agent_trust_store(self) -> TrustStore:
        return self._agent_trust


class _RemoteCatalog:
    """The merchant's inventory, poked over HTTP so the drop can be triggered."""

    def __init__(self, merchant) -> None:
        self._merchant = merchant

    def open_sales(self) -> None:
        self._merchant._http.post("/inventory/open-sales").raise_for_status()  # noqa: SLF001


@dataclass
class RemoteWorld:
    """The same surface as :class:`World`, but every role is another process.

    Scenarios written against ``World`` run unchanged here. What changes is that
    the agent's key is the only private key in this process — the mandates come
    back over the wire from a Trusted Surface that will not hand its key over.
    """

    keyring: KeyRing
    merchant: object
    credentials_provider: object
    trusted_surface: object
    catalog: _RemoteCatalog
    agent_trust_store: TrustStore

    @classmethod
    def connect(cls, key_dir: Path | str | None = None) -> RemoteWorld:
        from ap2_demo.keys import RemoteTrustStore
        from ap2_demo.transport import clients

        merchant, credentials_provider, trusted_surface = clients()
        trust = RemoteTrustStore(
            {
                ROLES[peer].kid: f"{ROLES[peer].base_url}/.well-known/jwks.json"
                for peer in TRUSTED_PEERS[Role.SHOPPING_AGENT]
            }
        )
        return cls(
            keyring=KeyRing.load_or_create(key_dir),
            merchant=merchant,
            credentials_provider=credentials_provider,
            trusted_surface=trusted_surface,
            catalog=_RemoteCatalog(merchant),
            agent_trust_store=trust,
        )

    def agent(
        self, *, on_event: EventFn | None = None, signing_key=None
    ) -> ShoppingAgent:
        return ShoppingAgent(
            signing_key=signing_key or self.keyring.private(Role.SHOPPING_AGENT),
            merchant=self.merchant,
            credentials_provider=self.credentials_provider,
            trusted_surface=self.trusted_surface,
            on_event=on_event or (lambda _kind, _data: None),
        )
