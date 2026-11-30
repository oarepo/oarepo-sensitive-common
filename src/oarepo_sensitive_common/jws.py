# SPDX-FileCopyrightText: 2026 CESNET z.s.p.o.
# SPDX-License-Identifier: MIT

"""Compact JWS with EdDSA (Ed25519): every signed token between the parts.

Every token between the parts is signed by its sender with an Ed25519 key and
checked by its receiver: key-use grants (repository -> HSM gateway) and the
messages between the repository and the ENCRES (see [`messages`][oarepo_sensitive_common.messages]).

PyJWT does the encoding, the signature, ``alg``, ``aud`` (exact match),
``exp``, ``iat`` and ``nbf``. On top of it, the rules all parts share:

- a size cap (``max_size``), checked before anything is parsed;
- a header of only ``alg`` (``EdDSA``), ``kid`` and ``typ``: nothing that could
  change how the token is read (``crit``, ``jku``, ``alg: none``, ...);
- ``typ`` present and exactly the expected one, so that one kind of token can't
  be passed off as another;
- the key chosen by ``kid`` from a fixed set of trusted keys (two during a
  rotation), never from anything the token says about where to find a key;
- ``exp``, ``iat`` and ``aud`` required, ``aud`` a single string equal to the
  receiver's identity, and 30 s allowance for clock differences between the parts;
- a lifetime (``exp - iat``) of at most ``MAX_LIFETIME``, so a mis-set TTL or a
  bug in a sender can't make a token that is good for days.

A refusal raises [`JWSError`][oarepo_sensitive_common.jws.JWSError]. Its message is one of a fixed set of short
reasons, safe to log: it never contains the token.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Any

import jwt

if TYPE_CHECKING:
    from collections.abc import Mapping

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

MAX_MESSAGE = 16 * 1024  # bytes; grants are capped lower (messages.MAX_GRANT)
LEEWAY = 30  # seconds of clock difference between the parts allowed on exp, iat and nbf
MAX_LIFETIME = 600  # seconds from iat to exp; grants are ~5 min, messages ~1 min
HEADER_FIELDS = frozenset({"alg", "kid", "typ"})
COMPACT_RE = re.compile(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")

# PyJWT error -> our reason; the first match wins (InvalidSignatureError is a DecodeError)
_REASONS: tuple[tuple[type[jwt.PyJWTError], str], ...] = (
    (jwt.InvalidSignatureError, "bad signature"),
    (jwt.InvalidAudienceError, "wrong audience"),
    (jwt.ExpiredSignatureError, "expired"),
    (jwt.ImmatureSignatureError, "not yet valid"),
    (jwt.MissingRequiredClaimError, "missing claim"),
    (jwt.PyJWTError, "malformed"),
)


class JWSError(ValueError):
    """The token is not acceptable; the message is the reason (safe to log, contains no token)."""


def sign(key: Ed25519PrivateKey, kid: str, claims: Mapping[str, Any], typ: str) -> str:
    """Return a compact JWS of ``claims``, with ``kid`` and ``typ`` in its header."""
    if not typ:
        raise ValueError("every signed token has a typ")
    if not _lifetime_ok(claims):
        raise ValueError(f"every signed token has an iat and an exp at most {MAX_LIFETIME} s after it")
    return jwt.encode(dict(claims), key, algorithm="EdDSA", headers={"kid": kid, "typ": typ})


def verify(
    token: str,
    trusted: Mapping[str, Ed25519PublicKey],
    *,
    typ: str,
    audience: str,
    max_size: int = MAX_MESSAGE,
) -> dict[str, Any]:
    """Return the claims of ``token`` if it is acceptable.

    Otherwise raise [`JWSError`][oarepo_sensitive_common.jws.JWSError], with the reason.

    ``trusted``: kid -> public key, the keys the sender may sign with (two during a rotation).
    """
    return verify_kid(token, trusted, typ=typ, audience=audience, max_size=max_size)[0]


def verify_kid(
    token: str,
    trusted: Mapping[str, Ed25519PublicKey],
    *,
    typ: str,
    audience: str,
    max_size: int = MAX_MESSAGE,
) -> tuple[dict[str, Any], str]:
    """Like [`verify`][oarepo_sensitive_common.jws.verify], but also return the ``kid`` that signed ``token``.

    For a receiver that reports which key accepted a token; the header is read
    once, not twice.
    """
    if not isinstance(token, str):
        raise JWSError("malformed")
    if len(token) > max_size:
        raise JWSError("too large")
    if not COMPACT_RE.fullmatch(token):
        raise JWSError("malformed")
    try:
        header = jwt.get_unverified_header(token)
        if header.get("alg") != "EdDSA":
            raise JWSError("unsupported algorithm")
        if not set(header) <= HEADER_FIELDS:
            raise JWSError("unsupported header")
        if header.get("typ") != typ:
            raise JWSError("wrong type")
        kid = header.get("kid")
        key = trusted.get(kid) if isinstance(kid, str) else None
        if key is None or not isinstance(kid, str):
            raise JWSError("unknown signing key")
        claims = jwt.decode(
            token,
            key,
            algorithms=["EdDSA"],
            audience=audience,
            leeway=LEEWAY,
            options={"require": ["exp", "iat", "aud"], "strict_aud": True},
        )
        if not _lifetime_ok(claims):
            raise JWSError("lifetime too long")
    except jwt.PyJWTError as e:
        reason = next(r for cls, r in _REASONS if isinstance(e, cls))
        raise JWSError(reason) from None
    return claims, kid


def _lifetime_ok(claims: Mapping[str, Any]) -> bool:
    """Return whether ``claims`` have an integer ``iat`` and ``exp`` at most ``MAX_LIFETIME`` apart."""
    iat, exp = claims.get("iat"), claims.get("exp")
    if not all(isinstance(v, int) and not isinstance(v, bool) for v in (iat, exp)):
        return False
    return exp - iat <= MAX_LIFETIME  # ty: ignore[unsupported-operator] a negative one is merely expired
