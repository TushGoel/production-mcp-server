"""JWKS verification, scope hierarchy and WWW-Authenticate challenges."""

import base64
import hashlib
import hmac
import json

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from jwt.algorithms import ECAlgorithm, RSAAlgorithm

from src.authz import (
    JwksKeySource,
    TokenError,
    TokenIssuer,
    TokenVerifier,
    https_jwks_fetcher,
    www_authenticate,
)

ISSUER = "https://auth.example.com"
AUDIENCE = "https://mcp.example.com"
KNOWN = {"deployments:read", "deployments:write", "deployments:admin", "logs:read"}
NOW = 1_800_000_000
PRM = "https://mcp.example.com/.well-known/oauth-protected-resource"

RSA_A = rsa.generate_private_key(public_exponent=65537, key_size=2048)
RSA_B = rsa.generate_private_key(public_exponent=65537, key_size=2048)
EC_A = ec.generate_private_key(ec.SECP256R1())


def _b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _jwk(private_key, kid, alg, use="sig"):
    if alg == "RS256":
        data = RSAAlgorithm.to_jwk(private_key.public_key(), as_dict=True)
    else:
        data = ECAlgorithm.to_jwk(private_key.public_key(), as_dict=True)
    data.update({"kid": kid, "alg": alg, "use": use})
    return data


def _claims(**overrides):
    base = {
        "iss": ISSUER,
        "sub": "agent-7",
        "aud": AUDIENCE,
        "iat": NOW,
        "nbf": NOW,
        "exp": NOW + 300,
        "jti": "j1",
        "tenant": "acme",
        "scope": "logs:read",
        "run_id": "run-1",
    }
    base.update(overrides)
    return base


def _sign(private_key, kid, alg="RS256", **claims):
    headers = {"kid": kid} if kid is not None else {}
    return jwt.encode(_claims(**claims), private_key, algorithm=alg, headers=headers)


class Fetcher:
    """Serves a sequence of JWKS documents and counts calls."""

    def __init__(self, *documents):
        self.documents = list(documents)
        self.calls = 0

    def __call__(self):
        self.calls += 1
        doc = self.documents[min(self.calls, len(self.documents)) - 1]
        if isinstance(doc, Exception):
            raise doc
        return doc


class Clock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t


def _verifier(fetcher, clock=None, **kwargs):
    source = JwksKeySource(fetcher, min_refresh_seconds=60, clock=clock or Clock())
    return TokenVerifier(source, ISSUER, AUDIENCE, KNOWN, **kwargs)


def _rejects(verifier, token, code="invalid_token", status=401):
    with pytest.raises(TokenError) as exc:
        verifier.verify(token, now=NOW + 10)
    assert (exc.value.code, exc.value.http_status) == (code, status)
    return exc.value


class TestJwksValid:
    def test_rs256_token(self):
        v = _verifier(Fetcher({"keys": [_jwk(RSA_A, "a", "RS256")]}))
        assert v.verify(_sign(RSA_A, "a"), now=NOW + 10).tenant == "acme"

    def test_es256_token(self):
        v = _verifier(Fetcher({"keys": [_jwk(EC_A, "e", "ES256")]}))
        assert (
            v.verify(_sign(EC_A, "e", alg="ES256"), now=NOW + 10).subject == "agent-7"
        )

    def test_claim_checks_still_apply(self):
        v = _verifier(Fetcher({"keys": [_jwk(RSA_A, "a", "RS256")]}))
        _rejects(v, _sign(RSA_A, "a", aud="https://other.example.com"))
        _rejects(v, _sign(RSA_A, "a", iss="https://evil.example.com"))


class TestKeyRotation:
    def test_unknown_kid_refreshes_once_and_finds_rotated_key(self):
        fetch = Fetcher(
            {"keys": [_jwk(RSA_A, "a", "RS256")]},
            {"keys": [_jwk(RSA_A, "a", "RS256"), _jwk(RSA_B, "b", "RS256")]},
        )
        clock = Clock()
        v = _verifier(fetch, clock)
        v.verify(_sign(RSA_A, "a"), now=NOW + 10)
        clock.t = 61
        assert v.verify(_sign(RSA_B, "b"), now=NOW + 10).tenant == "acme"
        assert fetch.calls == 2

    def test_refresh_is_rate_limited(self):
        fetch = Fetcher({"keys": [_jwk(RSA_A, "a", "RS256")]})
        v = _verifier(fetch)
        v.verify(_sign(RSA_A, "a"), now=NOW + 10)
        for kid in ("x1", "x2", "x3"):
            _rejects(v, _sign(RSA_B, kid))
        assert fetch.calls == 1

    def test_failed_refresh_keeps_old_keys_and_fails_closed(self):
        fetch = Fetcher({"keys": [_jwk(RSA_A, "a", "RS256")]}, OSError("down"))
        clock = Clock()
        v = _verifier(fetch, clock)
        v.verify(_sign(RSA_A, "a"), now=NOW + 10)
        clock.t = 61
        _rejects(v, _sign(RSA_B, "b"))
        assert v.verify(_sign(RSA_A, "a"), now=NOW + 10).tenant == "acme"

    def test_first_fetch_failure_rejects(self):
        _rejects(_verifier(Fetcher(OSError("down"))), _sign(RSA_A, "a"))


class TestJwksRejects:
    def test_missing_kid(self):
        v = _verifier(Fetcher({"keys": [_jwk(RSA_A, "a", "RS256")]}))
        _rejects(v, _sign(RSA_A, None))

    def test_wrong_key_for_kid(self):
        v = _verifier(Fetcher({"keys": [_jwk(RSA_A, "a", "RS256")]}))
        _rejects(v, _sign(RSA_B, "a"))

    def test_hs256_with_public_key_as_secret(self):
        # Algorithm confusion: sign HS256 using the server's public key bytes.
        # PyJWT refuses PEM keys as HMAC secrets, so the token is built by hand.
        pem = RSA_A.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        head = _b64(json.dumps({"alg": "HS256", "typ": "JWT", "kid": "a"}).encode())
        body = _b64(json.dumps(_claims()).encode())
        sig = _b64(hmac.new(pem, f"{head}.{body}".encode(), hashlib.sha256).digest())
        v = _verifier(Fetcher({"keys": [_jwk(RSA_A, "a", "RS256")]}))
        err = _rejects(v, f"{head}.{body}.{sig}")
        assert "not allowed" in str(err)

    def test_header_alg_must_match_key(self):
        v = _verifier(
            Fetcher({"keys": [_jwk(RSA_A, "a", "RS256"), _jwk(EC_A, "e", "ES256")]})
        )
        err = _rejects(v, _sign(EC_A, "a", alg="ES256"))
        assert "does not match" in str(err)

    def test_alg_none(self):
        v = _verifier(Fetcher({"keys": [_jwk(RSA_A, "a", "RS256")]}))
        _rejects(v, jwt.encode(_claims(), None, algorithm="none", headers={"kid": "a"}))

    def test_encryption_keys_are_ignored(self):
        v = _verifier(Fetcher({"keys": [_jwk(RSA_A, "a", "RS256", use="enc")]}))
        _rejects(v, _sign(RSA_A, "a"))

    def test_only_asymmetric_algorithms_allowed(self):
        with pytest.raises(ValueError):
            JwksKeySource(Fetcher({"keys": []}), algorithms=["HS256"])

    def test_fetcher_requires_https(self):
        with pytest.raises(ValueError):
            https_jwks_fetcher("http://auth.example.com/jwks.json")


IMPLIES = {
    "deployments:admin": ["deployments:write"],
    "deployments:write": ["deployments:read"],
}


class TestScopeHierarchy:
    def _principal(self, scope):
        key = b"k" * 32
        token = TokenIssuer(key, ISSUER).issue(
            "agent-7", "acme", scope.split(), AUDIENCE, "run-1", now=NOW
        )
        v = TokenVerifier(key, ISSUER, AUDIENCE, KNOWN, scope_implies=IMPLIES)
        return v.verify(token, now=NOW + 10)

    def test_broader_scope_satisfies_narrower(self):
        p = self._principal("deployments:write")
        assert p.has_scopes({"deployments:read"})
        assert p.scopes == frozenset({"deployments:write"})

    def test_applied_transitively(self):
        assert self._principal("deployments:admin").has_scopes({"deployments:read"})

    def test_narrower_does_not_imply_broader(self):
        assert not self._principal("deployments:read").has_scopes({"deployments:write"})

    def test_require_scopes_names_every_missing_scope(self):
        p = self._principal("logs:read")
        with pytest.raises(TokenError) as exc:
            p.require_scopes({"deployments:write", "logs:read", "deployments:read"})
        assert (exc.value.code, exc.value.http_status) == ("insufficient_scope", 403)
        assert exc.value.required_scopes == (
            "deployments:read",
            "deployments:write",
            "logs:read",
        )

    def test_hierarchy_must_use_known_scopes(self):
        with pytest.raises(ValueError):
            TokenVerifier(
                b"k" * 32, ISSUER, AUDIENCE, KNOWN, scope_implies={"x": ["y"]}
            )


class TestWwwAuthenticate:
    def test_no_token(self):
        assert www_authenticate(PRM, scopes=["logs:read"]) == (
            f'Bearer resource_metadata="{PRM}", scope="logs:read"'
        )

    def test_invalid_token(self):
        header = www_authenticate(PRM, TokenError.invalid("token has expired"))
        assert header == (
            f'Bearer error="invalid_token", resource_metadata="{PRM}", '
            'error_description="token has expired"'
        )

    def test_insufficient_scope_lists_required_scopes(self):
        err = TokenError.insufficient_scope("x", ["deployments:write", "logs:read"])
        header = www_authenticate(PRM, err)
        assert 'error="insufficient_scope"' in header
        assert 'scope="deployments:write logs:read"' in header

    def test_description_cannot_break_out_of_quotes(self):
        header = www_authenticate(PRM, TokenError.invalid('bad "x" \\ y'))
        assert header.endswith('error_description="bad x  y"')

    @pytest.mark.parametrize("bad", ['https://a.example.com/"x', "https://a b", "x\\y"])
    def test_rejects_unsafe_metadata_uri(self, bad):
        with pytest.raises(ValueError):
            www_authenticate(bad)
