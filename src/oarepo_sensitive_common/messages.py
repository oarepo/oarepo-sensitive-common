# SPDX-FileCopyrightText: 2026 CESNET z.s.p.o.
# SPDX-License-Identifier: MIT

"""The format the parts agree on: message types, audit ids, and key-use grants.

The repository and the ENCRES exchange signed messages: an integrity check of an
upload and its result; resolving a download code and the answer; and the four of a
ZIP conversion. The repository issues key-use grants that the ENCRES passes on to
the HSM gateway. Each kind of token has its own ``typ``, below.

**The conversion.** A depositor who can't produce Crypt4GH may upload a
password-protected ZIP. The repository inspects it without the password, but only
the ENCRES may see the plaintext, so the browser takes the password straight to
the ENCRES, with a single-use password code. The ENCRES uses the code up with the
repository (``CONVERT_RESOLVE_REQUEST``, answered by ``CONVERSION``), decrypts the
ZIP, encrypts the entries as Crypt4GH for the repository's key, asks for more part
URLs while it uploads the result (``CONVERT_PARTS_REQUEST``, answered by
``CONVERT_PARTS``), and reports the outcome (``CONVERT_RESULT``).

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

import base64
import hashlib
import hmac
import re
import secrets
import time
from typing import TYPE_CHECKING, Any

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

from . import jws

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable, Mapping, Sequence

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

# --- single-use codes ----------------------------------------------------------------
# A download starts with a single-use code: the repository makes it, the browser
# carries it to the ENCRES (``GET /d/<code>``), and the ENCRES sends it back to the
# repository to resolve. A request the browser makes on its own (prefetch, prerender,
# link previews) would use the code up before the user asked for anything, so both
# the repository and the ENCRES refuse those before anything else.
#
# A password code, which starts a ZIP conversion, has the same shape and the same
# rules: the repository issues it for one file and one user, the browser carries it
# to the ENCRES (``/p/<code>``), and the ENCRES resolves it with the repository.
#
# Every code carries its expiry and a MAC under a key the repository and the ENCRES
# share (CODE_KEY_MIN bytes or more, in a file):
#
#     base64url( exp (4, big-endian) || random (32) || HMAC-SHA256(key, kind || exp || random)[:16] )
#
# so the ENCRES refuses a made-up, altered or expired code itself, without asking the
# repository (an anonymous flood of random codes never reaches it). The MAC is a filter,
# not the authorization: the repository's ticket still decides, once. ``kind`` keeps a
# download code from passing as a password code and back.

DOWNLOAD_CODE = "dl"  # the kind of a download code (/d/)
PASSWORD_CODE = "pw"  # noqa: S105 - the kind of a password code (/p/), not a password
ZIP_DOWNLOAD_CODE = "zp"  # the kind of a ZIP download code (/z/): a password and the decrypted ZIP
PLAIN_DOWNLOAD_CODE = "pl"  # the kind of a plaintext download code (/f/): the decrypted file, no password
CODE_RE = re.compile(r"[A-Za-z0-9_-]{70}")  # 52 bytes, base64url without padding
CODE_KEY_MIN = 32  # bytes of a code key
_CODE_RANDOM = 32
_CODE_TAG = 16

# (header, word): a request is speculative if the header contains the word
SPECULATIVE_HEADERS = (
    ("Sec-Purpose", "prefetch"),  # also covers "prefetch;prerender"
    ("Purpose", "prefetch"),
    ("X-Purpose", "preview"),
    ("X-Moz", "prefetch"),
)


def _code_tag(key: bytes, kind: str, body: bytes) -> bytes:
    return hmac.new(key, kind.encode() + body, hashlib.sha256).digest()[:_CODE_TAG]


def new_code(key: bytes, kind: str, ttl: int, now: int | None = None) -> str:
    """Return a new single-use code of ``kind``, valid for ``ttl`` seconds, MAC'd with ``key``.

    256 random bits, the expiry and the MAC in 70 base64url characters (``CODE_RE``).
    The code is a bearer token: whoever has it can use it once, so it is never
    logged, and only a hash of it (or a value encrypted under a key derived from
    it) is stored.
    """
    if len(key) < CODE_KEY_MIN:
        raise ValueError(f"a code key has at least {CODE_KEY_MIN} bytes")
    exp = (int(time.time()) if now is None else now) + ttl
    body = exp.to_bytes(4, "big") + secrets.token_bytes(_CODE_RANDOM)
    return base64.urlsafe_b64encode(body + _code_tag(key, kind, body)).rstrip(b"=").decode()


def check_code(code: object, keys: Iterable[bytes], kind: str, now: int | None = None) -> bool:
    """Return whether ``code`` is a code of ``kind`` made with one of ``keys`` (two during a rotation), not expired.

    ``True`` only means the repository made it: whether it is still unused is the
    repository's to say. Allows ``jws.LEEWAY`` of clock difference.
    """
    if not isinstance(code, str) or not CODE_RE.fullmatch(code):
        return False
    raw = base64.urlsafe_b64decode(code + "==")
    if base64.urlsafe_b64encode(raw).rstrip(b"=").decode() != code:  # one spelling only
        return False
    body, tag = raw[:-_CODE_TAG], raw[-_CODE_TAG:]
    if int.from_bytes(body[:4], "big") + jws.LEEWAY < (int(time.time()) if now is None else now):
        return False
    return any(hmac.compare_digest(_code_tag(key, kind, body), tag) for key in keys)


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


# --- the conversion's result ---------------------------------------------------------
#
# The result of a conversion must carry enough for the repository to complete the upload
# of the converted file, but a signed message is capped at 16 KiB (jws.MAX_MESSAGE): the
# ETags of about 250 parts fill it, i.e. a file of about 1.2 GB. So the result carries a
# digest of them instead, and the repository lists the parts from S3 and computes the
# same one.


def parts_digest(parts: Iterable[tuple[int, str]]) -> str:
    """Return the SHA-256 (hex) of ``(number, ETag)`` pairs, in order.

    One ``<number>:<ETag>`` line per part, the ETag without its quotes, joined
    with newlines, UTF-8. The ENCRES computes it from the parts it uploaded, the
    repository from the parts S3 holds when it completes the upload; a mismatch
    is refused (the stored file wouldn't be the one checked).
    """
    lines = "\n".join(f"{number}:{etag.strip('"')}" for number, etag in parts)
    return hashlib.sha256(lines.encode()).hexdigest()
