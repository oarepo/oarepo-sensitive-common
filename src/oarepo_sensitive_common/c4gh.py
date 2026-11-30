# SPDX-FileCopyrightText: 2026 CESNET z.s.p.o.
# SPDX-License-Identifier: MIT

"""The Crypt4GH container's fixed sizes, which the repository and the ENCRES both count in.

The repository reads a header and computes a header's length; the ENCRES reads one,
rebuilds one for a requester, and writes a new file. A mismatch would be a wrong
offset (the data blocks would be read as a header) or a wrong data block, so the
numbers live here once.
"""

from __future__ import annotations

MAGIC = b"crypt4gh"
VERSION = 1
PREAMBLE = 16
"""Bytes before the first header packet: the magic (8), the version (4) and the packet count (4)."""

PACKET_TYPE_DATA_ENCRYPTION_PARAMETERS = 0
"""Header type: encryption parameters."""

PACKET_TYPE_EDIT_LIST = 1
"""Header type: edit list."""

CHACHA20_POLY1305 = 0
"""The only encryption method, of the header packet's data key and of every data block."""

SEGMENT = 64 * 1024
"""Bytes of plaintext per data block (the last one is shorter)."""

NONCE = 12
"""Bytes of a data block's nonce, which precedes its ciphertext."""

MAC = 16
"""Bytes of a data block's Poly1305 tag, after its ciphertext."""

KEY = 32
"""Bytes of an X25519 public key, private key or data key."""
