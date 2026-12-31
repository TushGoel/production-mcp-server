"""
Short-lived, audience-bound access tokens for agent runs.

The server, not the caller, decides who the caller is. An agent presents a
signed token; the server verifies it and builds a Principal from the verified
claims. Nothing the caller asserts outside the token is trusted.

Checks follow the MCP authorization spec (2026-07-28, "Token Handling",
"Access Token Privilege Restriction" and "Scope Challenge Handling"):

- the token must be issued for this server (``aud`` = the server's canonical URI)
- invalid or expired tokens are rejected (HTTP 401, ``invalid_token``)
- scopes outside the server's known set are rejected (HTTP 403,
  ``insufficient_scope``) rather than silently dropped
- a broader scope satisfies the narrower scopes it implies
- 401 and 403 responses carry a ``WWW-Authenticate`` challenge that points to
  the Protected Resource Metadata document (RFC 9728)

Two key modes:

- ``bytes``: HS256 with a local key, for the demo and tests
- ``JwksKeySource``: RS256/ES256 keys from the authorization server's JWKS,
  selected by ``kid``. The algorithm is pinned to the key, so a token cannot
  pick a weaker algorithm than the key it claims.
"""

from __future__ import annotations

import json
import re
import secrets
import time
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import Any

import jwt

MAX_TTL_SECONDS = 15 * 60
ALGORITHM = "HS256"
ASYMMETRIC_ALGORITHMS = frozenset({"RS256", "ES256"})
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

    def __init__(
        self,
        code: str,
        message: str,
        http_status: int,
        required_scopes: Iterable[str] = (),
    ) -> None:
        super().__init__(message)
        self.code = code
        self.http_status = http_status
        self.required_scopes = tuple(sorted(set(required_scopes)))

    @classmethod
    def invalid(cls, message: str) -> TokenError:
        return cls("invalid_token", message, 401)

    @classmethod
    def insufficient_scope(
        cls, message: str, required_scopes: Iterable[str] = ()
    ) -> TokenError:
        return cls("insufficient_scope", message, 403, required_scopes)


@dataclass(frozen=True)
class Principal:
    """Who is calling, built only from verified token claims.

    ``scopes`` is what the token granted. ``effective_scopes`` adds the scopes
    those imply under the server's hierarchy; checks use ``effective_scopes``.
    """

    subject: str
    tenant: str
    scopes: frozenset[str]
    effective_scopes: frozenset[str]
    run_id: str
    token_id: str
    expires_at: int

    def has_scopes(self, required: Iterable[str]) -> bool:
        return set(required) <= self.effective_scopes

    def require_scopes(self, required: Iterable[str]) -> None:
        """Raise a 403 ``insufficient_scope`` naming every scope the operation needs."""
        needed = set(required)
        if not needed <= self.effective_scopes:
            raise TokenError.insufficient_scope(
                f"missing scopes: {sorted(needed - self.effective_scopes)}",
                required_scopes=needed,
            )


def _check_key(key: bytes) -> bytes:
    if not isinstance(key, bytes) or len(key) < MIN_KEY_BYTES:
        raise ValueError(f"signing key must be at least {MIN_KEY_BYTES} bytes")
    return key


class JwksKeySource:
    """Verification keys from an authorization server's JWKS, selected by ``kid``.

    ``fetch`` returns the JWKS document as a dict. Keys load on first use. An
    unknown ``kid`` triggers one refresh (to pick up a rotated key), at most once
    per ``min_refresh_seconds``, so a stream of made-up ``kid`` values cannot make
    the server hammer the JWKS endpoint. If a refresh fails, the previous keys
    stay in use and the unknown ``kid`` is rejected: the check fails closed.
    """

    def __init__(
        self,
        fetch: Callable[[], Mapping[str, Any]],
        algorithms: Iterable[str] = ("RS256", "ES256"),
        min_refresh_seconds: float = 300,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        algs = frozenset(algorithms)
        if not algs or not algs <= ASYMMETRIC_ALGORITHMS:
            raise ValueError(
                f"algorithms must be a subset of {sorted(ASYMMETRIC_ALGORITHMS)}"
            )
        self._fetch = fetch
        self._algorithms = algs
        self._min_refresh = min_refresh_seconds
        self._clock = clock
        self._keys: dict[str, jwt.PyJWK] = {}
        self._last_refresh: float | None = None

    def _refresh(self) -> None:
        self._last_refresh = self._clock()
        try:
            key_set = jwt.PyJWKSet.from_dict(dict(self._fetch()))
        except (OSError, ValueError, TypeError, jwt.PyJWKSetError):
            return  # network, JSON or key-format failure: keep the old keys
        self._keys = {
            k.key_id: k
            for k in key_set.keys
            if k.key_id
            and k.algorithm_name in self._algorithms
            and k.public_key_use in (None, "sig")
        }

    def _may_refresh(self) -> bool:
        return (
            self._last_refresh is None
            or self._clock() - self._last_refresh >= self._min_refresh
        )

    def key_for(self, kid: Any, alg: Any) -> Any:
        """Return the verification key for a token header, or raise ``invalid_token``."""
        if alg not in self._algorithms:
            raise TokenError.invalid("token algorithm is not allowed")
        if not isinstance(kid, str) or not kid:
            raise TokenError.invalid("token has no key id")
        jwk = self._keys.get(kid)
        if jwk is None and self._may_refresh():
            self._refresh()
            jwk = self._keys.get(kid)
        if jwk is None:
            raise TokenError.invalid("unknown signing key")
        if jwk.algorithm_name != alg:
            raise TokenError.invalid("token algorithm does not match its key")
        return jwk.key


def https_jwks_fetcher(url: str, timeout_seconds: float = 5.0) -> Callable[[], dict]:
    """A ``fetch`` for ``JwksKeySource`` that reads a JWKS URL over HTTPS only."""
    if urllib.parse.urlsplit(url).scheme != "https":
        raise ValueError("JWKS URL must use https")

    def fetch() -> dict:
        with urllib.request.urlopen(url, timeout=timeout_seconds) as resp:
            return json.loads(resp.read(1_000_000))

    return fetch


def _scope_closure(
    scopes: frozenset[str], implies: Mapping[str, frozenset[str]]
) -> frozenset[str]:
    result = set(scopes)
    pending = list(scopes)
    while pending:
        for implied in implies.get(pending.pop(), ()):
            if implied not in result:
                result.add(implied)
                pending.append(implied)
    return frozenset(result)


class TokenIssuer:
    """Issues HS256 tokens for the demo. In production this is the authorization server."""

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
    """Verifies tokens presented to this MCP server and returns a Principal.

    ``scope_implies`` maps a broader scope to the narrower scopes it grants,
    e.g. ``{"deployments:write": ["deployments:read"]}``. It is applied
    transitively.
    """

    def __init__(
        self,
        key: bytes | JwksKeySource,
        issuer: str,
        audience: str,
        known_scopes: Iterable[str],
        leeway_seconds: int = 0,
        max_ttl_seconds: int = MAX_TTL_SECONDS,
        scope_implies: Mapping[str, Iterable[str]] | None = None,
    ) -> None:
        self._key = key if isinstance(key, JwksKeySource) else _check_key(key)
        self._issuer = issuer
        self._audience = audience
        self._known_scopes = frozenset(known_scopes)
        self._leeway = leeway_seconds
        self._max_ttl = max_ttl_seconds
        self._implies = {
            broad: frozenset(narrow) for broad, narrow in (scope_implies or {}).items()
        }
        mentioned = set(self._implies).union(*self._implies.values())
        if not mentioned <= self._known_scopes:
            raise ValueError(
                f"scope_implies uses unknown scopes: {sorted(mentioned - self._known_scopes)}"
            )

    def _key_and_algorithms(self, token: str) -> tuple[Any, list[str]]:
        if not isinstance(self._key, JwksKeySource):
            return self._key, [ALGORITHM]
        try:
            header = jwt.get_unverified_header(token)
        except jwt.InvalidTokenError as exc:
            raise TokenError.invalid("token signature or format is invalid") from exc
        alg = header.get("alg")
        return self._key.key_for(header.get("kid"), alg), [alg]

    def verify(self, token: str, now: int | None = None) -> Principal:
        if not token or not isinstance(token, str):
            raise TokenError.invalid("missing bearer token")
        current = int(time.time()) if now is None else now
        key, algorithms = self._key_and_algorithms(token)
        try:
            # Signature, alg allow-list, audience and issuer are checked here.
            # Time claims are checked below against `current` so tests can pin the clock.
            claims = jwt.decode(
                token,
                key,
                algorithms=algorithms,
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
            effective_scopes=_scope_closure(scopes, self._implies),
            run_id=claims["run_id"],
            token_id=claims["jti"],
            expires_at=exp,
        )


# RFC 6750 section 3: quoted values may not contain '"' or '\'.
_UNSAFE_CHALLENGE_CHARS = re.compile(r"[^\x20\x21\x23-\x5b\x5d-\x7e]")


def www_authenticate(
    resource_metadata: str,
    error: TokenError | None = None,
    scopes: Iterable[str] | None = None,
) -> str:
    """Build the ``WWW-Authenticate`` value for a 401 or 403 response.

    Pass ``error=None`` when the request had no token at all (RFC 6750 sends no
    error code in that case). ``scopes`` defaults to the error's required scopes.
    """
    if _UNSAFE_CHALLENGE_CHARS.search(resource_metadata) or " " in resource_metadata:
        raise ValueError("resource_metadata must be a plain URI")
    params = []
    if error is not None:
        params.append(f'error="{error.code}"')
    params.append(f'resource_metadata="{resource_metadata}"')
    scope_list = sorted(
        set(scopes if scopes is not None else (error.required_scopes if error else ()))
    )
    if scope_list:
        params.append(f'scope="{" ".join(scope_list)}"')
    if error is not None:
        description = _UNSAFE_CHALLENGE_CHARS.sub("", str(error))
        params.append(f'error_description="{description}"')
    return "Bearer " + ", ".join(params)
