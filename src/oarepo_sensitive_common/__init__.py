# SPDX-FileCopyrightText: 2026 CESNET z.s.p.o.
# SPDX-License-Identifier: MIT

"""Common tasks which the repository, the ENCRES (re-encryption service) and the HSM gateway must do the same way.

- :mod:`.jws`: signing and checking every signed token (EdDSA compact JWS);
- :mod:`.messages`: the format the parts agree on (types, audit ids, grants);
- :mod:`.config`: configuration helpers (TOML tables, identities, key files).

The three parts are separate services: the repository (an Invenio extension)
keeps the files and decides who may read them; the ENCRES re-encrypts the
Crypt4GH headers of uploaded files for each requester and checks uploads; the
HSM gateway holds the repository's private keys and does only the key agreement
(ECDH) for the ENCRES. They trust each other only through signed tokens, so the
rules for making and checking those tokens live here, once. The README explains
the terms.
"""

from __future__ import annotations
