# SPDX-FileCopyrightText: 2026 CESNET z.s.p.o.
# SPDX-License-Identifier: MIT

"""The format between the parts: grants as the repository makes them and the HSM gateway checks them."""

from __future__ import annotations

import time

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from oarepo_sensitive_common import jws, messages

GRANT_KEY = Ed25519PrivateKey.generate()
HSM = "https://hsm-gateway.test"


def point() -> str:
    return X25519PrivateKey.generate().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()


P1, P2 = point(), point()


def test_types_are_distinct():
    """Every kind of token has its own typ, so one can't be passed off as another."""
    types = [
        messages.GRANT,
        messages.CHECK_REQUEST,
        messages.CHECK_RESULT,
        messages.RESOLVE_REQUEST,
        messages.RESOLUTION,
        messages.CONVERT_RESOLVE_REQUEST,
        messages.CONVERSION,
        messages.CONVERT_RESULT,
        messages.CONVERT_PARTS_REQUEST,
        messages.CONVERT_PARTS,
    ]
    assert len(set(types)) == len(types)
    assert all(t.endswith("+jwt") for t in types)


@pytest.mark.parametrize(
    ("constant", "value"),
    [
        # the typ of every signed token and the audit prefixes: part of the protocol between
        # the parts, so a typo here breaks one side and a value test catches it
        (messages.GRANT, "hsm-grant+jwt"),
        (messages.CHECK_REQUEST, "encres-check+jwt"),
        (messages.CHECK_RESULT, "encres-check-result+jwt"),
        (messages.RESOLVE_REQUEST, "encres-resolve+jwt"),
        (messages.RESOLUTION, "encres-resolution+jwt"),
        (messages.CONVERT_RESOLVE_REQUEST, "encres-convert-resolve+jwt"),
        (messages.CONVERSION, "encres-conversion+jwt"),
        (messages.CONVERT_RESULT, "encres-convert-result+jwt"),
        (messages.CONVERT_PARTS_REQUEST, "encres-convert-parts+jwt"),
        (messages.CONVERT_PARTS, "encres-convert-parts-answer+jwt"),
        (messages.CHECK_AUDIT_PREFIX, "chk:"),
        (messages.DOWNLOAD_AUDIT_PREFIX, "dl:"),
        (messages.CONVERT_AUDIT_PREFIX, "cnv:"),
        (messages.PUBLIC_KEY_AUDIT_ID, "encres:public-key"),
    ],
)
def test_constants_are_the_protocol(constant, value):
    """The parts are deployed separately; these strings are the format between them."""
    assert constant == value


def test_grant_round_trip():
    """The repository's grant, sent unchanged by the ENCRES, allows exactly its points for its audit id."""
    claims = messages.grant_claims(issuer="https://repo.test", audience=HSM, audit_id="chk:f-1", points=[P1], ttl=300)
    grant = jws.sign(GRANT_KEY, "grants-1", claims, typ=messages.GRANT)
    assert len(grant) <= messages.MAX_GRANT
    verified = jws.verify(
        grant, {"grants-1": GRANT_KEY.public_key()}, typ=messages.GRANT, audience=HSM, max_size=messages.MAX_GRANT
    )
    assert messages.check_grant(verified, "chk:f-1", P1) is None
    assert messages.check_grant(verified, "chk:f-1", P2) == "point not granted"
    assert messages.check_grant(verified, "chk:f-2", P1) == "audit id mismatch"


def test_grant_claims():
    claims = messages.grant_claims(issuer="i", audience="a", audit_id="dl:t-1", points=[P1, P2], ttl=300, now=1000)
    assert claims == {"iss": "i", "aud": "a", "rid": "dl:t-1", "pts": [P1, P2], "iat": 1000, "exp": 1300}


@pytest.mark.parametrize(
    ("audit_id", "points", "reason"),
    [
        ("chk:f 1", [P1], "not an audit id"),
        ("x" * 65, [P1], "not an audit id"),
        ("chk:f-1", [], "1 to 16 points"),
        ("chk:f-1", [P1.upper()], "lowercase hex"),  # the HSM gateway's paths are lowercase
        ("chk:f-1", [P1[:-2]], "lowercase hex"),
        ("chk:f-1", [point() for _ in range(messages.MAX_POINTS + 1)], "1 to 16 points"),
    ],
)
def test_grant_claims_refuses_what_the_hsm_gateway_would(audit_id, points, reason):
    with pytest.raises(ValueError, match=reason):
        messages.grant_claims(issuer="i", audience="a", audit_id=audit_id, points=points, ttl=300)


@pytest.mark.parametrize(
    ("claims", "reason"),
    [
        ({"rid": "chk:f-1", "pts": [P1.upper()]}, None),  # compared case-insensitively
        ({"rid": "chk:f-1", "pts": [P2, P1]}, None),
        ({"pts": [P1]}, "audit id mismatch"),
        ({"rid": "chk:f-1", "pts": P1}, "malformed points"),  # a string, not a list
        ({"rid": "chk:f-1", "pts": [P1] * (messages.MAX_POINTS + 1)}, "malformed points"),
        ({"rid": "chk:f-1", "pts": [1, None]}, "point not granted"),
        ({"rid": "chk:f-1", "pts": []}, "point not granted"),
    ],
)
def test_check_grant(claims, reason):
    assert messages.check_grant(claims, "chk:f-1", P1) == reason


@pytest.mark.parametrize(
    "audit_id",
    [
        f"{messages.CHECK_AUDIT_PREFIX}f-1",
        f"{messages.DOWNLOAD_AUDIT_PREFIX}t-1",
        f"{messages.CONVERT_AUDIT_PREFIX}f-1",
        messages.PUBLIC_KEY_AUDIT_ID,
    ],
)
def test_audit_id_forms_match_the_rule(audit_id):
    assert messages.AUDIT_ID_RE.fullmatch(audit_id)


# --- requests and answers ------------------------------------------------------------

REPO_KEY = Ed25519PrivateKey.generate()
ENCRES_KEY = Ed25519PrivateKey.generate()
REPO = "https://repository.test"
ENCRES = "https://encres.test"
TRUST_REPO = {"repo-1": REPO_KEY.public_key()}
TRUST_ENCRES = {"encres-1": ENCRES_KEY.public_key()}


def request(**claims):
    return messages.sign_request(
        REPO_KEY, "repo-1", typ=messages.CHECK_REQUEST, issuer=REPO, audience=ENCRES, ttl=60, claims=claims
    )


def answer(req: str, **claims):
    return messages.sign_answer(
        ENCRES_KEY,
        "encres-1",
        typ=messages.CHECK_RESULT,
        issuer=ENCRES,
        audience=REPO,
        ttl=60,
        req=req,
        claims=claims,
    )


def test_request_and_answer_round_trip():
    """A request gets a new jti; the answer quotes it, and both sides check who sent what to whom."""
    token, jti = request(rid="chk:f-1")
    claims = messages.verify_request(token, TRUST_REPO, typ=messages.CHECK_REQUEST, issuer=REPO, audience=ENCRES)
    assert claims["rid"] == "chk:f-1"
    assert claims["jti"] == jti
    assert claims["exp"] == claims["iat"] + 60
    reply = answer(claims["jti"], status="valid")
    result = messages.verify_answer(
        reply, TRUST_ENCRES, typ=messages.CHECK_RESULT, issuer=ENCRES, audience=REPO, req=jti
    )
    assert result["status"] == "valid"
    assert result["req"] == jti


def test_new_jti_per_request():
    assert request()[1] != request()[1]


def test_message_fields_cant_override_the_standard_claims():
    """A message's own fields never replace iss, aud, exp, jti or req."""
    token, jti = request(iss="https://evil.test", aud="https://other.test", exp=2**40, jti="mine")
    claims = messages.verify_request(token, TRUST_REPO, typ=messages.CHECK_REQUEST, issuer=REPO, audience=ENCRES)
    assert (claims["iss"], claims["aud"], claims["jti"]) == (REPO, ENCRES, jti)
    assert claims["exp"] < 2**40
    reply = messages.sign_answer(
        ENCRES_KEY,
        "encres-1",
        typ=messages.CHECK_RESULT,
        issuer=ENCRES,
        audience=REPO,
        ttl=60,
        req="the-real-jti",
        claims={"req": "another"},
    )
    assert messages.verify_answer(
        reply, TRUST_ENCRES, typ=messages.CHECK_RESULT, issuer=ENCRES, audience=REPO, req="the-real-jti"
    )


def test_request_refusals():
    token, _ = request()
    with pytest.raises(jws.JWSError, match=r"^wrong issuer$"):
        messages.verify_request(token, TRUST_REPO, typ=messages.CHECK_REQUEST, issuer=ENCRES, audience=ENCRES)
    now = int(time.time())
    no_jti = jws.sign(
        REPO_KEY, "repo-1", {"iss": REPO, "aud": ENCRES, "iat": now, "exp": now + 60}, typ=messages.CHECK_REQUEST
    )
    with pytest.raises(jws.JWSError, match=r"^missing claim$"):
        messages.verify_request(no_jti, TRUST_REPO, typ=messages.CHECK_REQUEST, issuer=REPO, audience=ENCRES)
    with pytest.raises(jws.JWSError, match=r"^wrong type$"):  # jws.verify's checks come first
        messages.verify_request(token, TRUST_REPO, typ=messages.RESOLVE_REQUEST, issuer=REPO, audience=ENCRES)


def test_answer_refusals():
    """An answer to another request, or from someone else, is refused."""
    _, jti = request()
    _, other_jti = request()
    old = answer(other_jti)
    with pytest.raises(jws.JWSError, match=r"^not the answer to our request$"):
        messages.verify_answer(old, TRUST_ENCRES, typ=messages.CHECK_RESULT, issuer=ENCRES, audience=REPO, req=jti)
    with pytest.raises(jws.JWSError, match=r"^wrong issuer$"):
        messages.verify_answer(
            answer(jti), TRUST_ENCRES, typ=messages.CHECK_RESULT, issuer=REPO, audience=REPO, req=jti
        )


# --- downloads -----------------------------------------------------------------------


KEY = b"k" * 32
OLD_KEY = b"o" * 32


def test_codes():
    codes = {messages.new_code(KEY, messages.DOWNLOAD_CODE, 60) for _ in range(100)}
    assert len(codes) == 100
    assert all(messages.CODE_RE.fullmatch(c) for c in codes)
    assert all(messages.check_code(c, [KEY], messages.DOWNLOAD_CODE) for c in codes)


def test_code_refused():
    code = messages.new_code(KEY, messages.DOWNLOAD_CODE, 60, now=1000)
    check = messages.check_code
    assert check(code, [KEY], messages.DOWNLOAD_CODE, now=1000)
    assert not check(code, [KEY], messages.PASSWORD_CODE, now=1000)  # the other kind
    assert not check(code, [OLD_KEY], messages.DOWNLOAD_CODE, now=1000)  # another key
    assert check(code, [OLD_KEY, KEY], messages.DOWNLOAD_CODE, now=1000)  # a rotation
    assert check(code, [KEY], messages.DOWNLOAD_CODE, now=1060 + jws.LEEWAY)
    assert not check(code, [KEY], messages.DOWNLOAD_CODE, now=1061 + jws.LEEWAY)  # expired
    tampered = code[:10] + ("A" if code[10] != "A" else "B") + code[11:]
    for bad in (tampered, code[:-1], code + "A", "A" * 70, "A" * 43, None, 42):
        assert not check(bad, [KEY], messages.DOWNLOAD_CODE, now=1000)
    # the last character carries 2 unused bits: another spelling of the same bytes is refused
    other = code[:-1] + ("B" if code[-1] == "A" else chr(ord(code[-1]) + 1))
    assert not check(other, [KEY], messages.DOWNLOAD_CODE, now=1000)


def test_code_key_too_short():
    with pytest.raises(ValueError, match="32 bytes"):
        messages.new_code(b"short", messages.DOWNLOAD_CODE, 60)


@pytest.mark.parametrize("kind", [messages.DOWNLOAD_CODE, messages.PASSWORD_CODE, messages.ZIP_DOWNLOAD_CODE])
def test_each_code_kind_is_its_own(kind):
    """A code of one kind never passes as another: a /d/ code can't be redeemed at /z/ or /p/."""
    code = messages.new_code(KEY, kind, 60, now=1000)
    for other in (messages.DOWNLOAD_CODE, messages.PASSWORD_CODE, messages.ZIP_DOWNLOAD_CODE):
        assert messages.check_code(code, [KEY], other, now=1000) is (other == kind)


@pytest.mark.parametrize(
    ("headers", "speculative"),
    [
        ({"Sec-Purpose": "prefetch;prerender"}, True),
        ({"Sec-Purpose": "Prefetch"}, True),
        ({"Purpose": "prefetch"}, True),
        ({"X-Purpose": "preview"}, True),
        ({"X-Moz": "prefetch"}, True),
        ({}, False),
        ({"Purpose": "navigate"}, False),
    ],
)
def test_is_speculative(headers, speculative):
    """Works with any header lookup: a dict here, werkzeug's headers or a WSGI environ in the parts."""
    assert messages.is_speculative(headers.get) is speculative
    environ = {"HTTP_" + k.upper().replace("-", "_"): v for k, v in headers.items()}
    assert messages.is_speculative(lambda name: environ.get("HTTP_" + name.upper().replace("-", "_"))) is speculative


# --- X25519 points --------------------------------------------------------------------

# the points of small order on Curve25519 (and their non-canonical encodings)
LOW_ORDER = [
    bytes(32),
    (1).to_bytes(32, "little"),
    bytes.fromhex("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
    bytes.fromhex("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),
    bytes.fromhex("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
    bytes.fromhex("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
    bytes.fromhex("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
]


@pytest.mark.parametrize("point", LOW_ORDER)
def test_low_order_points(point):
    assert messages.is_low_order(point)


def test_ordinary_points():
    assert not any(messages.is_low_order(bytes.fromhex(point())) for _ in range(20))


def test_low_order_needs_32_bytes():
    with pytest.raises(ValueError, match="32 bytes"):
        messages.is_low_order(b"x" * 31)


def test_parts_digest_is_the_one_the_parts_share():
    """One line per part, the ETag without its quotes: the ENCRES and the repository must hash alike."""
    parts = [(1, '"9b2cf535f27731c974343645a3985328"'), (2, "e0aa021e21dddbd6d8cecec71e9cf564")]
    assert messages.parts_digest(parts) == "89245fe161b2498bd6f82c429e0d938f9f67140310cbd7b13c6c6078a2dd51f2"
    assert messages.parts_digest([(1, "x")]) != messages.parts_digest([(2, "x")])
