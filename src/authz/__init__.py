"""Authorization layer: verified tokens, policy decisions, out-of-band approvals."""

from .policy import PolicyDecision, PolicyEngine, Resource
from .tokens import (
    MAX_TTL_SECONDS,
    JwksKeySource,
    Principal,
    TokenError,
    TokenIssuer,
    TokenVerifier,
    https_jwks_fetcher,
    www_authenticate,
)

__all__ = [
    "MAX_TTL_SECONDS",
    "JwksKeySource",
    "PolicyDecision",
    "PolicyEngine",
    "Principal",
    "Resource",
    "TokenError",
    "TokenIssuer",
    "TokenVerifier",
    "https_jwks_fetcher",
    "www_authenticate",
]
