import json

import pytest

import jwtcheck as jc

KEY = "server-secret"
NOW = 1_800_000_000


def token(payload=None, **kw):
    return jc.encode({"sub": "42", "exp": NOW + 600, **(payload or {})}, KEY, **kw)


def test_roundtrip():
    assert jc.verify(token(), KEY, ["HS256"], now=NOW)["sub"] == "42"


def test_matches_reference_token():
    # The example token shown on jwt.io, signed with "your-256-bit-secret".
    reference = ("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
                 ".eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ"
                 ".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c")
    payload = {"sub": "1234567890", "name": "John Doe", "iat": 1516239022}
    assert jc.encode(payload, "your-256-bit-secret") == reference
    assert jc.verify(reference, "your-256-bit-secret", ["HS256"], require=())["name"] == "John Doe"


def test_wrong_key_fails():
    with pytest.raises(jc.BadSignature):
        jc.verify(token(), "other-secret", ["HS256"], now=NOW)


def test_tampered_payload_fails():
    h, p, s = token().split(".")
    forged = jc.b64url_encode(json.dumps({"sub": "1", "exp": NOW + 600}).encode())
    with pytest.raises(jc.BadSignature):
        jc.verify(f"{h}.{forged}.{s}", KEY, ["HS256"], now=NOW)


def test_alg_none_is_rejected():
    header = jc.b64url_encode(b'{"alg":"none","typ":"JWT"}')
    body = jc.b64url_encode(json.dumps({"sub": "42", "exp": NOW + 600}).encode())
    with pytest.raises(jc.DisallowedAlgorithm):
        jc.verify(f"{header}.{body}.", KEY, ["HS256"], now=NOW)


def test_algorithm_must_be_in_allow_list():
    with pytest.raises(jc.DisallowedAlgorithm):
        jc.verify(token(alg="HS512"), KEY, ["HS256"], now=NOW)
    assert jc.verify(token(alg="HS512"), KEY, ["HS256", "HS512"], now=NOW)


def test_expiry_and_leeway():
    t = token({"exp": NOW - 10})
    with pytest.raises(jc.ExpiredToken):
        jc.verify(t, KEY, ["HS256"], now=NOW)
    assert jc.verify(t, KEY, ["HS256"], now=NOW, leeway=30)


def test_not_before():
    with pytest.raises(jc.NotYetValid):
        jc.verify(token({"nbf": NOW + 100}), KEY, ["HS256"], now=NOW)


def test_issuer_and_audience():
    t = token({"iss": "auth.example.com", "aud": ["api", "web"]})
    assert jc.verify(t, KEY, ["HS256"], issuer="auth.example.com", audience="web", now=NOW)
    with pytest.raises(jc.WrongIssuer):
        jc.verify(t, KEY, ["HS256"], issuer="evil.example.com", now=NOW)
    with pytest.raises(jc.WrongAudience):
        jc.verify(t, KEY, ["HS256"], audience="admin", now=NOW)


def test_missing_exp_is_rejected_by_default():
    t = jc.encode({"sub": "42"}, KEY)
    with pytest.raises(jc.MissingClaim):
        jc.verify(t, KEY, ["HS256"], now=NOW)


def test_malformed_tokens():
    for bad in ("abc", "a.b", "a.b.c.d", "!!.??.**"):
        with pytest.raises(jc.MalformedToken):
            jc.verify(bad, KEY, ["HS256"], now=NOW)


def test_audit_flags_risky_settings():
    t = jc.encode({"sub": "42", "password": "hunter2", "iat": NOW, "exp": NOW + 7 * 86400}, KEY, headers={"jku": "https://x"})
    messages = " ".join(m for _, m in jc.audit(t, now=NOW))
    assert "jku" in messages and "lifetime" in messages and "password" in messages
    assert any("never expires" in m for _, m in jc.audit(jc.encode({"sub": "1"}, KEY), now=NOW))
