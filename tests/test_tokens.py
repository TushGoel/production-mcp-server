"""Token verification: the server builds the Principal, the caller can't assert it."""

import base64
import json
import time

import jwt
import pytest

from src.authz import MAX_TTL_SECONDS, Principal, TokenError, TokenIssuer, TokenVerifier

KEY = b"k" * 32
OTHER_KEY = b"x" * 32
ISSUER = "https://auth.example.com"
AUDIENCE = "https://mcp.example.com"
KNOWN = {"deployments:read", "deployments:write", "logs:read"}
NOW = 1_800_000_000


@pytest.fixture
def issuer():
    return TokenIssuer(KEY, ISSUER)


@pytest.fixture
def verifier():
    return TokenVerifier(KEY, ISSUER, AUDIENCE, KNOWN)


def _issue(issuer, **overrides):
    args = {
        "subject": "agent-7",
        "tenant": "acme",
        "scopes": ["deployments:read", "logs:read"],
        "audience": AUDIENCE,
        "run_id": "run-1",
        "ttl_seconds": 300,
        "now": NOW,
    }
    args.update(overrides)
    return issuer.issue(**args)


def _raw(claims, key=KEY, alg="HS256"):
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
    base.update(claims)
    base = {k: v for k, v in base.items() if v is not None}
    return jwt.encode(base, key, algorithm=alg)


def _rejects(verifier, token, code="invalid_token", status=401, now=NOW + 10):
    with pytest.raises(TokenError) as exc:
        verifier.verify(token, now=now)
    assert exc.value.code == code
    assert exc.value.http_status == status
    return exc.value


class TestValidToken:
    def test_returns_principal_from_claims(self, issuer, verifier):
        p = verifier.verify(_issue(issuer), now=NOW + 10)
        assert isinstance(p, Principal)
        assert (p.subject, p.tenant, p.run_id) == ("agent-7", "acme", "run-1")
        assert p.scopes == frozenset({"deployments:read", "logs:read"})
        assert p.expires_at == NOW + 300
        assert p.token_id

    def test_has_scopes(self, issuer, verifier):
        p = verifier.verify(_issue(issuer), now=NOW + 10)
        assert p.has_scopes({"logs:read"})
        assert not p.has_scopes({"deployments:write"})

    def test_each_token_has_unique_id(self, issuer, verifier):
        a = verifier.verify(_issue(issuer), now=NOW + 10)
        b = verifier.verify(_issue(issuer), now=NOW + 10)
        assert a.token_id != b.token_id

    def test_uses_wall_clock_by_default(self, issuer, verifier):
        token = _issue(issuer, now=int(time.time()))
        assert verifier.verify(token).tenant == "acme"


class TestRejectedTokens:
    def test_expired(self, issuer, verifier):
        err = _rejects(verifier, _issue(issuer), now=NOW + 300)
        assert "expired" in str(err)

    def test_not_yet_valid(self, issuer, verifier):
        _rejects(verifier, _issue(issuer), now=NOW - 5)

    def test_wrong_audience(self, issuer, verifier):
        err = _rejects(
            verifier, _issue(issuer, audience="https://other-mcp.example.com")
        )
        assert "not issued for this server" in str(err)

    def test_wrong_issuer(self, verifier):
        _rejects(verifier, _raw({"iss": "https://evil.example.com"}))

    def test_tampered_signature(self, issuer, verifier):
        token = _issue(issuer)
        head, body, sig = token.split(".")
        flipped = sig[:-2] + ("AA" if sig[-2:] != "AA" else "BB")
        _rejects(verifier, f"{head}.{body}.{flipped}")

    def test_signed_with_other_key(self, verifier):
        _rejects(verifier, _raw({}, key=OTHER_KEY))

    def test_tenant_cannot_be_edited_without_resigning(self, issuer, verifier):
        # Swap in a payload claiming another tenant but keep the original signature.
        head, body, sig = _issue(issuer).split(".")
        claims = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
        claims["tenant"] = "globex"
        forged = (
            base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=").decode()
        )
        _rejects(verifier, f"{head}.{forged}.{sig}")

    def test_alg_none_rejected(self, verifier):
        unsigned = jwt.encode(
            {
                "iss": ISSUER,
                "sub": "a",
                "aud": AUDIENCE,
                "iat": NOW,
                "exp": NOW + 60,
                "jti": "j",
                "tenant": "acme",
                "scope": "logs:read",
                "run_id": "r",
            },
            key=None,
            algorithm="none",
        )
        _rejects(verifier, unsigned)

    @pytest.mark.parametrize(
        "claim", ["tenant", "sub", "run_id", "jti", "exp", "scope", "aud"]
    )
    def test_missing_required_claim(self, verifier, claim):
        _rejects(verifier, _raw({claim: None}))

    def test_empty_tenant(self, verifier):
        _rejects(verifier, _raw({"tenant": ""}))

    def test_unknown_scope_is_403_not_dropped(self, issuer, verifier):
        token = _issue(issuer, scopes=["logs:read", "admin:everything"])
        err = _rejects(verifier, token, code="insufficient_scope", status=403)
        assert "admin:everything" in str(err)

    def test_lifetime_over_server_max(self, verifier):
        _rejects(verifier, _raw({"exp": NOW + MAX_TTL_SECONDS + 1}))

    def test_boolean_time_claim(self, verifier):
        _rejects(verifier, _raw({"nbf": True}))

    @pytest.mark.parametrize("token", ["", "not-a-jwt", "a.b.c"])
    def test_garbage(self, verifier, token):
        _rejects(verifier, token)


class TestIssuerLimits:
    def test_ttl_capped_at_15_minutes(self, issuer):
        with pytest.raises(ValueError):
            _issue(issuer, ttl_seconds=MAX_TTL_SECONDS + 1)

    def test_rejects_short_key(self):
        with pytest.raises(ValueError):
            TokenIssuer(b"short", ISSUER)
        with pytest.raises(ValueError):
            TokenVerifier(b"short", ISSUER, AUDIENCE, KNOWN)

    @pytest.mark.parametrize("field", ["subject", "tenant", "audience", "run_id"])
    def test_requires_identity_fields(self, issuer, field):
        with pytest.raises(ValueError):
            _issue(issuer, **{field: ""})

    def test_rejects_scope_with_space(self, issuer):
        with pytest.raises(ValueError):
            _issue(issuer, scopes=["logs:read deployments:write"])

    def test_leeway_allows_small_clock_skew(self, issuer):
        lenient = TokenVerifier(KEY, ISSUER, AUDIENCE, KNOWN, leeway_seconds=30)
        assert lenient.verify(_issue(issuer), now=NOW + 310).tenant == "acme"
