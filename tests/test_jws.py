# SPDX-FileCopyrightText: 2026 CESNET z.s.p.o.
# SPDX-License-Identifier: MIT

"""Compact JWS with EdDSA: what is accepted and what is refused, with which reason."""

from __future__ import annotations

import base64
import json
import time

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from oarepo_sensitive_common import jws

KEY = Ed25519PrivateKey.generate()
OTHER = Ed25519PrivateKey.generate()
TRUSTED = {"k1": KEY.public_key()}


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def token(claims=None, kid="k1", typ="t+jwt", key=KEY, header=None):
    # The signed test tokens in @pytest.mark.parametrize are created once, when
    # pytest loads this file, not when each test runs: they live as long as allowed.
    # Signed by hand, so that verify sees claims sign would refuse to make.
    now = int(time.time())
    claims = {"aud": "me", "iat": now, "exp": now + jws.MAX_LIFETIME, **(claims or {})}
    header = {"alg": "EdDSA", "kid": kid, "typ": typ} if header is None else header
    signing_input = f"{_b64(json.dumps(header).encode())}.{_b64(json.dumps(claims).encode())}"
    return f"{signing_input}.{_b64(key.sign(signing_input.encode()))}"


def test_valid_token():
    """The claims come back unchanged; the header has exactly alg, kid and typ."""
    tok = token({"x": 1})
    assert jws.verify(tok, TRUSTED, typ="t+jwt", audience="me")["x"] == 1
    header = json.loads(base64.urlsafe_b64decode(tok.split(".")[0] + "=="))
    assert header == {"alg": "EdDSA", "kid": "k1", "typ": "t+jwt"}


def test_every_token_has_a_typ():
    """Sign refuses to make a token without typ: every kind of token has its own."""
    with pytest.raises(ValueError, match="typ"):
        jws.sign(KEY, "k1", {"aud": "me", "exp": 2**40}, typ="")


@pytest.mark.parametrize(
    ("tok", "reason"),
    [
        (None, "malformed"),
        ("not.a.token!", "malformed"),
        ("a.b", "malformed"),
        ("x" * 20000, "too large"),
        (token(header={"alg": "none", "kid": "k1", "typ": "t+jwt"}), "unsupported algorithm"),
        (token(header={"alg": "HS256", "kid": "k1", "typ": "t+jwt"}), "unsupported algorithm"),
        (token(header={"alg": "EdDSA", "kid": "k1", "typ": "t+jwt", "jku": "https://evil"}), "unsupported header"),
        (token(header={"alg": "EdDSA", "kid": "k1", "typ": "t+jwt", "crit": ["x"]}), "malformed"),  # PyJWT
        (token(header={"alg": "EdDSA", "kid": "k1"}), "wrong type"),  # no typ
        (token(typ="other+jwt"), "wrong type"),
        (token(kid="k2"), "unknown signing key"),
        (token(header={"alg": "EdDSA", "kid": 1, "typ": "t+jwt"}), "malformed"),  # PyJWT: kid must be a string
        (token(key=OTHER), "bad signature"),
        (token({"aud": "someone-else"}), "wrong audience"),
        (token({"aud": ["me", "other"]}), "wrong audience"),  # a list, even one naming us
        (token({"exp": None}), "missing claim"),
        (token({"exp": "soon"}), "malformed"),
        (token({"iat": int(time.time()) + 3600}), "not yet valid"),
        (token({"nbf": int(time.time()) + 3600}), "not yet valid"),
        (token({"exp": int(time.time()) - 31}), "expired"),
        (token({"iat": None}), "missing claim"),
        (token({"iat": int(time.time()) - 1, "exp": int(time.time()) + jws.MAX_LIFETIME}), "lifetime too long"),
    ],
)
def test_refused(tok, reason):
    """Each rule holds on its own, and the reason says which one."""
    with pytest.raises(jws.JWSError, match=f"^{reason}$"):
        jws.verify(tok, TRUSTED, typ="t+jwt", audience="me")


def test_missing_audience_is_refused():
    now = int(time.time())
    claims = {"iat": now, "exp": now + 60}
    with pytest.raises(jws.JWSError, match=r"^missing claim$"):
        jws.verify(jws.sign(KEY, "k1", claims, typ="t+jwt"), TRUSTED, typ="t+jwt", audience="me")


@pytest.mark.parametrize(
    "claims",
    [{"exp": 2**40}, {"iat": 0, "exp": jws.MAX_LIFETIME + 1}, {"iat": 0.5, "exp": 60}],
)
def test_sign_refuses_long_lived_tokens(claims):
    """A mis-set TTL fails where it is made, not only at the receiver."""
    with pytest.raises(ValueError, match="iat"):
        jws.sign(KEY, "k1", {"aud": "me", **claims}, typ="t+jwt")


def test_tampered_claims_are_refused():
    """Changing a claim breaks the signature."""
    header, _claims, sig = token({"x": 1}).split(".")
    forged = _b64(json.dumps({"aud": "me", "iat": int(time.time()), "exp": 2**40, "x": 2}).encode())
    with pytest.raises(jws.JWSError, match=r"^bad signature$"):
        jws.verify(f"{header}.{forged}.{sig}", TRUSTED, typ="t+jwt", audience="me")


def test_size_cap_is_the_callers():
    """Grants are capped lower than messages (messages.MAX_GRANT)."""
    tok = token({"pad": "x" * 3000})
    assert jws.verify(tok, TRUSTED, typ="t+jwt", audience="me")
    with pytest.raises(jws.JWSError, match=r"^too large$"):
        jws.verify(tok, TRUSTED, typ="t+jwt", audience="me", max_size=1024)


def test_clock_allowance():
    """LEEWAY s past exp is still accepted (clocks of the parts may differ); a little more is not."""
    now = int(time.time())
    assert jws.verify(token({"iat": now - 100, "exp": now - jws.LEEWAY + 1}), TRUSTED, typ="t+jwt", audience="me")
    with pytest.raises(jws.JWSError, match=r"^expired$"):
        jws.verify(token({"iat": now - 100, "exp": now - jws.LEEWAY - 2}), TRUSTED, typ="t+jwt", audience="me")


def test_reasons_never_contain_the_token():
    secret = token({"secret": "do-not-log"})
    with pytest.raises(jws.JWSError) as e:
        jws.verify(secret, TRUSTED, typ="other+jwt", audience="me")
    assert secret not in str(e.value)
    assert "do-not-log" not in str(e.value)


def test_verify_kid_names_the_key_that_signed():
    """A receiver that reports which key accepted a token gets it from the same parse as verify."""
    claims, kid = jws.verify_kid(token({"x": 1}), TRUSTED, typ="t+jwt", audience="me")
    assert claims["x"] == 1
    assert kid == "k1"
    with pytest.raises(jws.JWSError, match=r"^unknown signing key$"):
        jws.verify_kid(token(kid="other"), TRUSTED, typ="t+jwt", audience="me")
