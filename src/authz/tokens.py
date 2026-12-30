"""
Short-lived, audience-bound access tokens for agent runs.

The server, not the caller, decides who the caller is. An agent presents a
signed token; the server verifies it and builds a Principal from the verified
claims. Nothing the caller asserts outside the token is trusted.

Checks follow the MCP authorization spec (2025-06-18, "Token Handling" and
"Access Token Privilege Restriction"):

- the token must be issued for this server (``aud`` = the server's canonical URI)
- invalid or expired tokens are rejected (HTTP 401, ``invalid_token``)
- scopes outside the server's known set are rejected (HTTP 403,
  ``insufficient_scope``) rather than silently dropped

The demo signs with HS256 and a local key. A real deployment would verify
RS256/ES256 tokens from an authorization server's JWKS; only the key handling
changes, the claim checks stay the same.
"""

from __future__ import annotations

import secrets
import time
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

import jwt

MAX_TTL_SECONDS = 15 * 60
ALGORITHM = "HS256"
MIN_KEY_BYTES = 32
REQUIRED_CLAIMS = (
    "iss",
    "sub",
    "aud",
    "exp",
    "iat",
    "jti",
    "tenant",
    "scope",
    "run_id",
)


class TokenError(Exception):
    """Token rejected. ``code`` and ``http_status`` map to OAuth error responses."""

    def __init__(self, code: str, message: str, http_status: int) -> None:
        super().__init__(message)
        self.code = code
        self.http_status = http_status

    @classmethod
    def invalid(cls, message: str) -> TokenError:
        return cls("invalid_token", message, 401)

    @classmethod
    def insufficient_scope(cls, message: str) -> TokenError:
        return cls("insufficient_scope", message, 403)


@dataclass(frozen=True)
class Principal:
    """Who is calling, built only from verified token claims."""

    subject: str
    tenant: str
    scopes: frozenset[str]
    run_id: str
    token_id: str
    expires_at: int

    def has_scopes(self, required: Iterable[str]) -> bool:
        return set(required) <= self.scopes


def _check_key(key: bytes) -> bytes:
    if not isinstance(key, bytes) or len(key) < MIN_KEY_BYTES:
        raise ValueError(f"signing key must be at least {MIN_KEY_BYTES} bytes")
    return key


class TokenIssuer:
    """Issues tokens. In production this is the authorization server, not the MCP server."""

    def __init__(
        self, key: bytes, issuer: str, max_ttl_seconds: int = MAX_TTL_SECONDS
    ) -> None:
        if not 0 < max_ttl_seconds <= MAX_TTL_SECONDS:
            raise ValueError(f"max_ttl_seconds must be in (0, {MAX_TTL_SECONDS}]")
        self._key = _check_key(key)
        self._issuer = issuer
        self._max_ttl = max_ttl_seconds

    def issue(
        self,
        subject: str,
        tenant: str,
        scopes: Iterable[str],
        audience: str,
        run_id: str,
        ttl_seconds: int = 300,
        now: int | None = None,
    ) -> str:
        if not 0 < ttl_seconds <= self._max_ttl:
            raise ValueError(f"ttl_seconds must be in (0, {self._max_ttl}]")
        for name, value in (
            ("subject", subject),
            ("tenant", tenant),
            ("audience", audience),
            ("run_id", run_id),
        ):
            if not value:
                raise ValueError(f"{name} is required")
        scope_list = sorted(set(scopes))
        if any(" " in s or not s for s in scope_list):
            raise ValueError("scopes must be non-empty and contain no spaces")
        issued_at = int(time.time()) if now is None else now
        claims: dict[str, Any] = {
            "iss": self._issuer,
            "sub": subject,
            "aud": audience,
            "iat": issued_at,
            "nbf": issued_at,
            "exp": issued_at + ttl_seconds,
            "jti": secrets.token_hex(16),
            "tenant": tenant,
            "scope": " ".join(scope_list),  # space-delimited, as in OAuth
            "run_id": run_id,
        }
        return jwt.encode(claims, self._key, algorithm=ALGORITHM)


class TokenVerifier:
    """Verifies tokens presented to this MCP server and returns a Principal."""

    def __init__(
        self,
        key: bytes,
        issuer: str,
        audience: str,
        known_scopes: Iterable[str],
        leeway_seconds: int = 0,
        max_ttl_seconds: int = MAX_TTL_SECONDS,
    ) -> None:
        self._key = _check_key(key)
        self._issuer = issuer
        self._audience = audience
        self._known_scopes = frozenset(known_scopes)
        self._leeway = leeway_seconds
        self._max_ttl = max_ttl_seconds

    def verify(self, token: str, now: int | None = None) -> Principal:
        if not token or not isinstance(token, str):
            raise TokenError.invalid("missing bearer token")
        current = int(time.time()) if now is None else now
        try:
            # Signature, alg allow-list, audience and issuer are checked here.
            # Time claims are checked below against `current` so tests can pin the clock.
            claims = jwt.decode(
                token,
                self._key,
                algorithms=[ALGORITHM],
                audience=self._audience,
                issuer=self._issuer,
                options={
                    "require": list(REQUIRED_CLAIMS),
                    "verify_exp": False,
                    "verify_nbf": False,
                    "verify_iat": False,
                },
            )
        except jwt.InvalidAudienceError as exc:
            raise TokenError.invalid("token was not issued for this server") from exc
        except jwt.InvalidIssuerError as exc:
            raise TokenError.invalid("untrusted token issuer") from exc
        except jwt.MissingRequiredClaimError as exc:
            raise TokenError.invalid(f"missing claim: {exc.claim}") from exc
        except jwt.InvalidTokenError as exc:
            raise TokenError.invalid("token signature or format is invalid") from exc

        exp, iat = claims["exp"], claims["iat"]
        nbf = claims.get("nbf", iat)
        if not all(
            isinstance(v, int) and not isinstance(v, bool) for v in (exp, iat, nbf)
        ):
            raise TokenError.invalid("time claims must be integers")
        if current >= exp + self._leeway:
            raise TokenError.invalid("token has expired")
        if current + self._leeway < nbf:
            raise TokenError.invalid("token is not valid yet")
        if exp - iat > self._max_ttl:
            raise TokenError.invalid("token lifetime exceeds the server maximum")

        for name in ("sub", "tenant", "run_id", "jti"):
            if not isinstance(claims[name], str) or not claims[name]:
                raise TokenError.invalid(f"claim '{name}' must be a non-empty string")
        if not isinstance(claims["scope"], str):
            raise TokenError.invalid("claim 'scope' must be a space-delimited string")

        scopes = frozenset(s for s in claims["scope"].split(" ") if s)
        unknown = scopes - self._known_scopes
        if unknown:
            raise TokenError.insufficient_scope(f"unknown scopes: {sorted(unknown)}")

        return Principal(
            subject=claims["sub"],
            tenant=claims["tenant"],
            scopes=scopes,
            run_id=claims["run_id"],
            token_id=claims["jti"],
            expires_at=exp,
        )
