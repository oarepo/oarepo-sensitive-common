# SPDX-FileCopyrightText: 2026 CESNET z.s.p.o.
# SPDX-License-Identifier: MIT

"""The format the parts agree on: message types, audit ids, and key-use grants.

The repository and the ENCRES exchange signed messages (an integrity check of
an upload and its result; resolving a download code and the answer), and the
repository issues key-use grants that the ENCRES passes on to the HSM gateway.
Each kind of token has its own ``typ``, below.

Every message is a request or the answer to one. A request carries a new
``jti``; its answer quotes it as ``req``, so an old answer can't be passed off
as the answer to a new request. [`sign_request`][oarepo_sensitive_common.messages.sign_request],
[`verify_request`][oarepo_sensitive_common.messages.verify_request],
[`sign_answer`][oarepo_sensitive_common.messages.sign_answer] and
[`verify_answer`][oarepo_sensitive_common.messages.verify_answer] add these
claims and the identities (``iss``, ``aud``) on top of [`jws`][oarepo_sensitive_common.jws].

Changing anything here changes the format between the parts, which are
deployed separately: it is a new minor version of this package, and all parts
are updated to it together. An incompatible change is a new major version.
"""

from __future__ import annotations

import re
import secrets
import time
from typing import TYPE_CHECKING, Any

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

from . import jws

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, Sequence

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

# --- message types: the typ of every signed token -----------------------------------
# One typ per kind of token, required on every token, so that a token of one kind is
# never accepted as another (jws.verify checks it).

GRANT = "hsm-grant+jwt"  # repository -> HSM gateway (through the ENCRES)
CHECK_REQUEST = "encres-check+jwt"  # repository -> ENCRES
CHECK_RESULT = "encres-check-result+jwt"  # ENCRES -> repository
RESOLVE_REQUEST = "encres-resolve+jwt"  # ENCRES -> repository
RESOLUTION = "encres-resolution+jwt"  # repository -> ENCRES
CONVERT_RESOLVE_REQUEST = "encres-convert-resolve+jwt"  # ENCRES -> repository (a password code)
CONVERSION = "encres-conversion+jwt"  # repository -> ENCRES (the conversion it may start)
CONVERT_RESULT = "encres-convert-result+jwt"  # ENCRES -> repository
CONVERT_PARTS_REQUEST = "encres-convert-parts+jwt"  # ENCRES -> repository (the next part URLs)
CONVERT_PARTS = "encres-convert-parts-answer+jwt"  # repository -> ENCRES (a batch of part URLs)

# --- audit ids ----------------------------------------------------------------------
# An audit id names one operation in the logs and audit records of all three parts. The
# ENCRES sends it to the HSM gateway as X-Request-Id, and the grant for the operation
# carries it as rid, so a grant can only be used for its own operation.

AUDIT_ID_RE = re.compile(r"[A-Za-z0-9._:-]{1,64}")
CHECK_AUDIT_PREFIX = "chk:"  # chk:<file id>, an integrity check
DOWNLOAD_AUDIT_PREFIX = "dl:"  # dl:<ticket id>, a download
CONVERT_AUDIT_PREFIX = "cnv:"  # cnv:<file id>, the conversion of an encrypted ZIP
PUBLIC_KEY_AUDIT_ID = "encres:public-key"  # reading a key's public key (needs no grant)

# --- downloads ------------------------------------------------------------------------
# A download starts with a single-use code: the repository makes it, the browser
# carries it to the ENCRES (``GET /d/<code>``), and the ENCRES sends it back to the
# repository to resolve. A request the browser makes on its own (prefetch, prerender,
# link previews) would use the code up before the user asked for anything, so both
# the repository and the ENCRES refuse those before anything else.

DOWNLOAD_CODE_RE = re.compile(r"[A-Za-z0-9_-]{43}")  # 32 random bytes, base64url without padding

# (header, word): a request is speculative if the header contains the word
SPECULATIVE_HEADERS = (
    ("Sec-Purpose", "prefetch"),  # also covers "prefetch;prerender"
    ("Purpose", "prefetch"),
    ("X-Purpose", "preview"),
    ("X-Moz", "prefetch"),
)


def new_download_code() -> str:
    """Return a new download code: 32 random bytes, 43 base64url characters."""
    return secrets.token_urlsafe(32)


def is_speculative(get_header: Callable[[str], str | None]) -> bool:
    """Return whether a request is one a browser made on its own (prefetch, preview).

    ``get_header`` returns a request header's value by its name, or None: e.g.
    ``request.headers.get`` (werkzeug), or for a WSGI environ
    ``lambda name: environ.get("HTTP_" + name.upper().replace("-", "_"))``.
    """
    return any(word in (get_header(name) or "").lower() for name, word in SPECULATIVE_HEADERS)


# --- Crypt4GH header limits ----------------------------------------------------------
# What a stored Crypt4GH header may be. The repository refuses anything larger at
# upload; the ENCRES reads headers with the same limits, so it is never stricter and a
# file accepted at upload always passes the integrity check. They bound the memory for
# a header; the HSM gateway's work is bounded by the grant's points (MAX_POINTS).

C4GH_MAX_PACKETS = 64  # packets can share a writer point: one per recipient, plus edit lists
C4GH_MAX_PACKET = 4096  # bytes; a data key packet has 108, an edit list grows by 8 per entry
C4GH_MAX_HEADER = 65536  # bytes; the repository and the ENCRES read at most this much


# --- X25519 points --------------------------------------------------------------------


def is_low_order(point: bytes) -> bool:
    """Return whether the 32-byte X25519 ``point`` lies in a small subgroup.

    The shared secret with such a point is all-zero for every private key, so
    anything encrypted with it (a header packet, a download for that recipient)
    can be opened by anyone. X25519 clamps private keys to multiples of the
    cofactor, so one exchange with a throw-away key tells: ``cryptography``
    refuses an all-zero result. Raises ``ValueError`` for anything not 32 bytes.
    """
    peer = X25519PublicKey.from_public_bytes(point)
    try:
        X25519PrivateKey.generate().exchange(peer)
    except ValueError:
        return True
    return False


# --- key-use grants -----------------------------------------------------------------
# The HSM gateway does an ECDH with the repository's private key only with a grant: a
# token signed by the repository that names the operation (rid, its audit id) and the
# Crypt4GH writer points (pts) of the one file it is for, valid for a few minutes. So
# an ENCRES that is compromised can't open the headers of other files.

MAX_GRANT = 4096  # bytes; a few points are well under 2 KB
MAX_POINTS = 16  # distinct writer points per file; each costs the HSM gateway one ECDH per key
POINT_RE = re.compile(r"[0-9a-f]{64}")  # an X25519 point, lowercase hex


def grant_claims(  # noqa: PLR0913 - keyword-only, each a claim of the grant
    *,
    issuer: str,
    audience: str,
    audit_id: str,
    points: Sequence[str],
    ttl: int,
    now: int | None = None,
) -> dict[str, Any]:
    """Return the claims of a key-use grant: ``audit_id`` may use the key for ``points``, for ``ttl`` seconds.

    Sign them with ``jws.sign(..., typ=GRANT)``. Raises ``ValueError`` for an
    audit id or points the HSM gateway would refuse.
    """
    if not AUDIT_ID_RE.fullmatch(audit_id):
        raise ValueError(f"not an audit id: {audit_id!r}")
    if not 1 <= len(points) <= MAX_POINTS or not all(isinstance(p, str) and POINT_RE.fullmatch(p) for p in points):
        raise ValueError(f"a grant names 1 to {MAX_POINTS} points, lowercase hex")
    issued = int(time.time()) if now is None else now
    return {
        "iss": issuer,
        "aud": audience,
        "rid": audit_id,
        "pts": list(points),
        "iat": issued,
        "exp": issued + ttl,
    }


def check_grant(claims: Mapping[str, Any], audit_id: str, point: str) -> str | None:
    """Return why the verified grant ``claims`` don't allow an ECDH with ``point`` for ``audit_id``, or None.

    Call it after ``jws.verify(..., typ=GRANT, max_size=MAX_GRANT)``. Points
    are compared case-insensitively.
    """
    if claims.get("rid") != audit_id:
        return "audit id mismatch"
    pts = claims.get("pts")
    if not isinstance(pts, list) or len(pts) > MAX_POINTS:
        return "malformed points"
    if point.lower() not in {p.lower() for p in pts if isinstance(p, str)}:
        return "point not granted"
    return None


# --- requests and answers ------------------------------------------------------------


def sign_request(  # noqa: PLR0913 - keyword-only: who signs, for whom, what
    key: Ed25519PrivateKey,
    kid: str,
    *,
    typ: str,
    issuer: str,
    audience: str,
    ttl: int,
    claims: Mapping[str, Any],
) -> tuple[str, str]:
    """Return a signed request and its new ``jti`` (the answer must quote it as ``req``).

    ``issuer`` is the sender's identity, ``audience`` the receiver's; the
    request is valid for ``ttl`` seconds. ``claims`` are the message's own
    fields, added to ``iss``, ``aud``, ``iat``, ``exp`` and ``jti``.
    """
    jti = secrets.token_urlsafe(16)
    now = int(time.time())
    full = {**claims, "iss": issuer, "aud": audience, "iat": now, "exp": now + ttl, "jti": jti}
    return jws.sign(key, kid, full, typ=typ), jti


def verify_request(
    token: str,
    trusted: Mapping[str, Ed25519PublicKey],
    *,
    typ: str,
    issuer: str,
    audience: str,
) -> dict[str, Any]:
    """Return the claims of a request from ``issuer`` to ``audience`` (us), or raise ``jws.JWSError``.

    Besides [`jws.verify`][oarepo_sensitive_common.jws.verify]: ``iss`` must
    be ``issuer`` (``wrong issuer``), and there must be a ``jti`` to answer
    (``missing claim``).
    """
    claims = jws.verify(token, trusted, typ=typ, audience=audience)
    if claims.get("iss") != issuer:
        raise jws.JWSError("wrong issuer")
    if not isinstance(claims.get("jti"), str) or not claims["jti"]:
        raise jws.JWSError("missing claim")
    return claims


def sign_answer(  # noqa: PLR0913 - keyword-only: who signs, for whom, to what, what
    key: Ed25519PrivateKey,
    kid: str,
    *,
    typ: str,
    issuer: str,
    audience: str,
    ttl: int,
    req: str,
    claims: Mapping[str, Any],
) -> str:
    """Return the signed answer to the request whose ``jti`` is ``req``.

    ``issuer`` is our identity, ``audience`` the requester's; ``claims`` are the
    answer's own fields, added to ``iss``, ``aud``, ``iat``, ``exp`` and ``req``.
    """
    now = int(time.time())
    full = {**claims, "iss": issuer, "aud": audience, "iat": now, "exp": now + ttl, "req": req}
    return jws.sign(key, kid, full, typ=typ)


def verify_answer(  # noqa: PLR0913 - keyword-only: from whom, for whom, to what
    token: str,
    trusted: Mapping[str, Ed25519PublicKey],
    *,
    typ: str,
    issuer: str,
    audience: str,
    req: str,
) -> dict[str, Any]:
    """Return the claims of ``issuer``'s answer to our request ``req`` (its ``jti``), or raise ``jws.JWSError``.

    Besides [`jws.verify`][oarepo_sensitive_common.jws.verify]: ``iss`` must
    be ``issuer`` (``wrong issuer``), and ``req`` must be our request's ``jti``
    (``not the answer to our request``).
    """
    claims = jws.verify(token, trusted, typ=typ, audience=audience)
    if claims.get("iss") != issuer:
        raise jws.JWSError("wrong issuer")
    if claims.get("req") != req:
        raise jws.JWSError("not the answer to our request")
    return claims
