"""ES256 key material and the trust store that verifiers resolve keys through.

Every AP2 role signs something:

==========================  ===================================================
Trusted Surface             open + closed mandates (Trusted Agent Provider model)
Shopping Agent              closed mandates, via Key Binding, when acting alone
Merchant                    the Checkout JWT and the Checkout Receipt
Credentials Provider        the scoped payment credential
Merchant Payment Processor  the Payment Receipt
==========================  ===================================================

Keys are generated on first use into ``.ap2-keys/`` (gitignored) so that the
five HTTP services can each load *only their own* private key and discover
everyone else's public key over ``/.well-known/jwks.json`` — the same shape a
real deployment would have.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from ap2.sdk.sdjwt.chain import X5cOrKidPublicKeyProvider
from cryptography.hazmat.primitives.asymmetric import ec
from jwcrypto.jwk import JWK

from ap2_demo.config import KEY_DIR_NAME, ROLES, Role


def generate_key(kid: str) -> JWK:
    """Mint a fresh P-256 signing key carrying ``kid``.

    AP2 mandates are ES256 SD-JWTs; the spec additionally requires a
    *randomised* signature scheme such as ECDSA (not Ed25519) so that the
    Checkout JWT hash cannot be attacked with precomputed tables.
    """
    jwk = JWK.from_pyca(ec.generate_private_key(ec.SECP256R1()))
    as_dict = json.loads(jwk.export_private())
    as_dict["kid"] = kid
    as_dict["alg"] = "ES256"
    return JWK.from_json(json.dumps(as_dict))


def public_of(key: JWK) -> JWK:
    """Strip the private half of ``key``."""
    return JWK.from_json(key.export_public())


def cnf_claim(key: JWK) -> dict:
    """Build an RFC 7800 ``cnf`` claim endorsing ``key`` as the holder key.

    An open mandate without a ``cnf`` would be a bearer token: anyone who
    intercepted it could bind it to a checkout of their choosing.
    """
    return {"jwk": json.loads(public_of(key).export())}


@dataclass
class KeyRing:
    """Private + public keys for every role, backed by a directory on disk."""

    directory: Path
    _private: dict[Role, JWK]

    @classmethod
    def load_or_create(cls, directory: Path | str | None = None) -> KeyRing:
        path = Path(directory) if directory else Path.cwd() / KEY_DIR_NAME
        path.mkdir(parents=True, exist_ok=True)
        private: dict[Role, JWK] = {}
        for role, cfg in ROLES.items():
            key_file = path / f"{role.value}.private.jwk.json"
            if key_file.exists():
                private[role] = JWK.from_json(key_file.read_text())
            else:
                key = generate_key(cfg.kid)
                key_file.write_text(key.export_private())
                key_file.chmod(0o600)
                private[role] = key
        return cls(directory=path, _private=private)

    @classmethod
    def ephemeral(cls) -> KeyRing:
        """An in-memory key ring — used by tests and the in-process demo."""
        return cls(
            directory=Path("<memory>"),
            _private={role: generate_key(cfg.kid) for role, cfg in ROLES.items()},
        )

    def private(self, role: Role) -> JWK:
        return self._private[role]

    def public(self, role: Role) -> JWK:
        return public_of(self._private[role])

    def jwks(self, role: Role) -> dict:
        """The JWKS document a role publishes at ``/.well-known/jwks.json``."""
        return {"keys": [json.loads(self.public(role).export())]}

    def trust_store(self) -> TrustStore:
        store = TrustStore()
        for role, cfg in ROLES.items():
            store.add(cfg.kid, self.public(role))
        return store


class TrustStore:
    """Maps a ``kid`` to the public key a verifier will accept it under.

    AP2 deliberately leaves *how* a verifier comes to trust a key out of scope.
    This demo implements the spec's **Trusted Agent Provider** model: verifiers
    hold a list of agent-provider keys they accept mandates from. Swapping this
    class for an OpenID4VP / user-credential resolver is the other model the
    spec describes, and nothing else in the codebase would change.
    """

    def __init__(self) -> None:
        self._keys: dict[str, JWK] = {}

    def add(self, kid: str, key: JWK) -> None:
        self._keys[kid] = key

    def add_jwks(self, jwks: dict) -> None:
        for entry in jwks.get("keys", []):
            key = JWK.from_json(json.dumps(entry))
            kid = entry.get("kid")
            if kid:
                self._keys[kid] = key

    def get(self, kid: str) -> JWK:
        try:
            return self._keys[kid]
        except KeyError:
            raise ValueError(
                f"untrusted signing key {kid!r}: not in this verifier's trust store"
            ) from None

    def key_provider(self) -> X5cOrKidPublicKeyProvider:
        """Root-of-trust resolver for :meth:`MandateClient.verify` on a chain."""
        return X5cOrKidPublicKeyProvider(kid_lookup=self.get)


class RemoteTrustStore(TrustStore):
    """A trust store that fetches a peer's JWKS the first time it needs it.

    Used when the roles run as separate processes. Each service starts holding
    only its own private key and a list of the peers it is *willing* to trust;
    the public keys arrive over ``/.well-known/jwks.json`` on demand, so the
    services can start in any order.
    """

    def __init__(self, sources: dict[str, str], timeout: float = 5.0) -> None:
        super().__init__()
        self._sources = sources
        self._timeout = timeout

    def get(self, kid: str) -> JWK:
        try:
            return super().get(kid)
        except ValueError:
            if kid not in self._sources:
                raise
        import httpx

        response = httpx.get(self._sources[kid], timeout=self._timeout)
        response.raise_for_status()
        self.add_jwks(response.json())
        return super().get(kid)
