# SPDX-FileCopyrightText: 2026 CESNET z.s.p.o.
# SPDX-License-Identifier: MIT

"""Common tasks which the repository, the ENCRES (re-encryption service) and the HSM gateway must do the same way.

- [`jws`][oarepo_sensitive_common.jws]: signing and checking every signed token (EdDSA compact JWS);
- [`messages`][oarepo_sensitive_common.messages]: the format the parts agree on (types, audit ids, grants,
  codes, requests and answers);
- [`zip`][oarepo_sensitive_common.zip]: what both sides of a ZIP conversion must agree on (limits, entry
  rules, the output's size bound);
- [`c4gh`][oarepo_sensitive_common.c4gh]: the Crypt4GH container's fixed sizes, which both sides count in;
- [`http`][oarepo_sensitive_common.http]: outgoing HTTP that never follows a redirect;
- [`config`][oarepo_sensitive_common.config]: configuration helpers (TOML tables, identities, key files);
- [`levels`][oarepo_sensitive_common.levels]: the security levels and what each one lets in and out.

The three parts are separate services: the repository (an Invenio extension)
keeps the files and decides who may read them; the ENCRES re-encrypts the
Crypt4GH headers of uploaded files for each requester and checks uploads; the
HSM gateway holds the repository's private keys and does only the key agreement
(ECDH) for the ENCRES. They trust each other only through signed tokens, so the
rules for making and checking those tokens live here, once. The README explains
the terms.
"""

from __future__ import annotations
