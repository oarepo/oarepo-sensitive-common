# SPDX-FileCopyrightText: 2026 CESNET z.s.p.o.
# SPDX-License-Identifier: MIT

"""The format the parts agree on: message types, audit ids, and key-use grants.

The repository and the ENCRES exchange signed messages (an integrity check of
an upload and its result; resolving a download code and the answer), and the
repository issues key-use grants that the ENCRES passes on to the HSM gateway.
Each kind of token has its own ``typ``, below.

Changing anything here changes the format between the parts, which are
deployed separately: it is a new minor version of this package, and all parts
are updated to it together. An incompatible change is a new major version.
"""

from __future__ import annotations

import re
import time
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

# --- message types: the typ of every signed token -----------------------------------
# One typ per kind of token, required on every token, so that a token of one kind is
# never accepted as another (jws.verify checks it).

GRANT = "hsm-grant+jwt"  # repository -> HSM gateway (through the ENCRES)
CHECK_REQUEST = "encres-check+jwt"  # repository -> ENCRES
CHECK_RESULT = "encres-check-result+jwt"  # ENCRES -> repository
RESOLVE_REQUEST = "encres-resolve+jwt"  # ENCRES -> repository
RESOLUTION = "encres-resolution+jwt"  # repository -> ENCRES

# --- audit ids ----------------------------------------------------------------------
# An audit id names one operation in the logs and audit records of all three parts. The
# ENCRES sends it to the HSM gateway as X-Request-Id, and the grant for the operation
# carries it as rid, so a grant can only be used for its own operation.

AUDIT_ID_RE = re.compile(r"[A-Za-z0-9._:-]{1,64}")
CHECK_AUDIT_PREFIX = "chk:"  # chk:<file id>, an integrity check
DOWNLOAD_AUDIT_PREFIX = "dl:"  # dl:<ticket id>, a download
PUBLIC_KEY_AUDIT_ID = "encres:public-key"  # reading a key's public key (needs no grant)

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
