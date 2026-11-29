# SPDX-FileCopyrightText: 2026 CESNET z.s.p.o.
# SPDX-License-Identifier: MIT

"""The limits on a ZIP uploaded for conversion to Crypt4GH.

The repository applies them when it inspects an upload (its central directory
only, no password needed); the ENCRES applies them again while converting it,
since it decompresses each entry to compute a CRC. Both sides read them from
here, so neither is stricter and a ZIP accepted at upload always converts.

A ZIP is the depositor's own file, so the limits guard the parsers and the
conversion, not the depositor: a large ZIP bomb, a central directory with
millions of entries, a legacy ZipCrypto file that CPython decrypts a few MB/s.
Invenio's own limits are for previews (``RECORDS_RESOURCES_ZIP_MAX_*``) and are
not used for sensitive ZIPs.

The values are the first guess, adjusted after real deposits.
"""

from __future__ import annotations

# Entries in a ZIP, counted from the central directory.
ZIP_MAX_ENTRIES = 10_000

# Total uncompressed size of all entries, in bytes: 1 TiB. Also bounds the memory
# of the ENCRES's entry-by-entry decompression (a zip bomb's whole point is to
# pass a small compressed size).
ZIP_MAX_TOTAL_UNCOMPRESSED = 1 << 40

# Largest uncompressed / compressed ratio for one entry. A file of zeros compresses
# about 1000:1, so the limit leaves room for real data and stops a bomb early.
ZIP_MAX_RATIO = 200

# Bytes of central directory (end-of-central-directory record and its entries), read by
# the repository at inspection; 16 MiB is far above 10 000 entries.
ZIP_MAX_CENTRAL_DIRECTORY = 16 << 20

# Largest ZipCrypto ZIP accepted (compressed and uncompressed), in bytes: 2 GiB. CPython
# decrypts ZipCrypto in pure Python at a few MB/s, so a larger one is refused with the
# reason rather than timed out.
ZIP_ZIPCRYPTO_MAX = 2 << 30
