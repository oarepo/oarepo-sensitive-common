# SPDX-FileCopyrightText: 2026 CESNET z.s.p.o.
# SPDX-License-Identifier: MIT

"""The format between the parts: grants as the repository makes them and the HSM gateway checks them."""

from __future__ import annotations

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
    ]
    assert len(set(types)) == len(types)
    assert all(t.endswith("+jwt") for t in types)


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
    [f"{messages.CHECK_AUDIT_PREFIX}f-1", f"{messages.DOWNLOAD_AUDIT_PREFIX}t-1", messages.PUBLIC_KEY_AUDIT_ID],
)
def test_audit_id_forms_match_the_rule(audit_id):
    assert messages.AUDIT_ID_RE.fullmatch(audit_id)
