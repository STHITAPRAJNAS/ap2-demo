"""Static configuration for the five AP2 roles in this demo.

AP2 v0.2 defines five roles (spec §Roles). This module gives each one a stable
identity, a signing-key id and — when the demo runs over HTTP — a base URL.

A single deployment may collapse several roles into one entity; keeping them
separate here is what makes the trust boundaries visible.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum


class Role(StrEnum):
    """The five AP2 roles, plus the demo's key-holding user."""

    SHOPPING_AGENT = "shopping_agent"
    TRUSTED_SURFACE = "trusted_surface"
    MERCHANT = "merchant"
    CREDENTIALS_PROVIDER = "credentials_provider"
    PAYMENT_PROCESSOR = "payment_processor"


@dataclass(frozen=True)
class RoleConfig:
    role: Role
    display_name: str
    issuer: str
    port: int
    kid: str

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"


ROLES: dict[Role, RoleConfig] = {
    Role.SHOPPING_AGENT: RoleConfig(
        role=Role.SHOPPING_AGENT,
        display_name="Shopping Agent",
        issuer="https://shopping-agent.demo.invalid",
        port=8010,
        kid="agent-key-1",
    ),
    Role.TRUSTED_SURFACE: RoleConfig(
        role=Role.TRUSTED_SURFACE,
        display_name="Trusted Surface",
        issuer="https://agent-provider.demo.invalid",
        port=8011,
        kid="agent-provider-key-1",
    ),
    Role.MERCHANT: RoleConfig(
        role=Role.MERCHANT,
        display_name="Merchant",
        issuer="https://demo-merchant.demo.invalid",
        port=8012,
        kid="merchant-key-1",
    ),
    Role.CREDENTIALS_PROVIDER: RoleConfig(
        role=Role.CREDENTIALS_PROVIDER,
        display_name="Credentials Provider",
        issuer="https://credentials-provider.demo.invalid",
        port=8013,
        kid="cp-key-1",
    ),
    Role.PAYMENT_PROCESSOR: RoleConfig(
        role=Role.PAYMENT_PROCESSOR,
        display_name="Merchant Payment Processor",
        issuer="https://mpp.demo.invalid",
        port=8014,
        kid="mpp-key-1",
    ),
}


# ── Audience labels ──────────────────────────────────────────────────────────
# The `aud` claim of a Key Binding JWT names the verifier a closed mandate is
# bound to. Presenting a merchant-bound mandate to the credentials provider
# (or vice versa) MUST fail, so these strings are part of the security model.
AUD_MERCHANT = "merchant"
AUD_CREDENTIALS_PROVIDER = "credentials-provider"
AUD_PAYMENT_PROCESSOR = "merchant-payment-processor"


# ── Demo constants ───────────────────────────────────────────────────────────
DEMO_USER_ID = "user_ada"
DEFAULT_CURRENCY = "USD"

#: How long a user-approved open mandate stays usable. The spec RECOMMENDS the
#: smallest window that lets the agent finish its task (spec §Autonomous).
OPEN_MANDATE_TTL_SECONDS = 15 * 60

#: Key material for the demo roles lives here, generated on first run.
KEY_DIR_NAME = ".ap2-keys"


#: Who each role will accept signatures from. AP2 leaves this out of scope, so
#: it is a deployment decision — and an important one. Giving every role every
#: key would make the demo pass just as often while deleting the property being
#: demonstrated, so the policy is written down explicitly instead.
TRUSTED_PEERS: dict[Role, list[Role]] = {
    # Verifiers of user authorisation trust the agent provider that runs the
    # Trusted Surface. (Under the User Credential model this would instead be
    # the credential issuer.)
    Role.MERCHANT: [Role.TRUSTED_SURFACE],
    Role.CREDENTIALS_PROVIDER: [Role.TRUSTED_SURFACE],
    # The processor re-verifies the user's mandate *and* the credential that
    # wraps it, so it needs both.
    Role.PAYMENT_PROCESSOR: [Role.TRUSTED_SURFACE, Role.CREDENTIALS_PROVIDER],
    # The agent signs; the only things it verifies are the receipts it is given.
    Role.SHOPPING_AGENT: [
        Role.MERCHANT,
        Role.PAYMENT_PROCESSOR,
        Role.CREDENTIALS_PROVIDER,
    ],
    Role.TRUSTED_SURFACE: [],
}
