# SPDX-FileCopyrightText: 2026 CESNET z.s.p.o.
# SPDX-License-Identifier: MIT

"""What both sides of a ZIP conversion must agree on: the limits, the format's rules, and the output's size bound.

The conversion: a depositor who can't produce Crypt4GH uploads a password-protected
ZIP (AES or legacy ZipCrypto). The repository inspects its central directory
without the password; only the ENCRES may hold the password and see the plaintext,
so it decrypts the entries and writes them as a plain ZIP, encrypted as Crypt4GH
for the repository's key.

The repository applies the limits when it inspects an upload (its central directory
only, no password needed); the ENCRES applies them again while converting it,
since it decompresses each entry to compute a CRC. Both sides read them from
here, so neither is stricter and a ZIP accepted at upload always converts.

A ZIP is the depositor's own file, so the limits guard the parsers and the
conversion, not the depositor: a large ZIP bomb, a central directory with
millions of entries, a legacy ZipCrypto file that CPython decrypts a few MB/s.
Invenio's own limits are for previews (``RECORDS_RESOURCES_ZIP_MAX_*``) and are
not used for sensitive ZIPs.

The names the converted ZIP will hold and the size of the Crypt4GH file a
conversion writes are shared too: the repository refuses unsafe names and
pre-signs the parts for the bound, the ENCRES writes the names and must stay
within the bound.

The values are the first guess, adjusted after real deposits.
"""

from __future__ import annotations

import unicodedata
from pathlib import PureWindowsPath
from typing import TYPE_CHECKING

from .c4gh import MAC, NONCE, SEGMENT

if TYPE_CHECKING:
    from collections.abc import Iterable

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

# --- the format's flags and methods --------------------------------------------------
# Both sides read the same central directory: the repository to decide whether it accepts
# the upload, the ENCRES to check that what it reads forward is what the repository saw.

ENCRYPTED_FLAG = 0x1  # set for an AES and a ZipCrypto entry alike
UTF8_FLAG = 0x800  # bit 11: the raw name is UTF-8, otherwise cp437
AES_METHOD = 99  # the entry's method; the real one is in the 0x9901 extra field
CONVERTIBLE_METHODS = frozenset({0, 8, 9, 12})
"""Stored, deflate, Deflate64 and bzip2: what the ENCRES's ``stream-unzip`` reads."""

UNIX_SYSTEM = 3  # "made by" system whose external attributes hold a Unix mode (symlinks, modes)


def name_problem(name: str) -> str | None:
    """Return why ``name`` would write outside the directory the ZIP is unzipped into, or None.

    The converted, plain ZIP is unzipped by people later, on any operating system.
    The repository refuses such a name at inspection; the ENCRES checks the names
    it writes again, as a second line of defence.
    """
    if "\x00" in name:
        return "entry names must not contain a NUL byte"
    normalized = name.replace("\\", "/")
    if normalized.startswith("/") or ".." in normalized.split("/"):
        return "entry names must be relative and must not contain '..'"
    if PureWindowsPath(normalized).drive:
        return "entry names must not start with a drive letter"
    if ":" in normalized:  # NTFS writes "a:b" to an alternate data stream of "a"
        return "entry names must not contain ':'"
    return None


class NameSet:
    """The names of one ZIP so far, refusing one that would clash with another when unzipped.

    On macOS and Windows, names that differ only in case or Unicode normalization
    are the same file, so one would silently overwrite the other; and nowhere can a
    file and a directory have the same path. The repository adds every entry at
    inspection, the ENCRES every entry it writes.
    """

    def __init__(self) -> None:
        """Start with no names."""
        self._files: dict[str, str] = {}  # folded path -> the name as given
        self._dirs: dict[str, str] = {}

    def add(self, name: str, *, is_dir: bool) -> str | None:
        """Add ``name``; return why it clashes with a name added before, or None."""
        parts = [
            unicodedata.normalize("NFC", part).casefold()
            for part in name.replace("\\", "/").split("/")
            if part not in {"", "."}
        ]
        for i in range(1, len(parts)):
            prefix = "/".join(parts[:i])
            if prefix in self._files:
                return f"{name}: {self._files[prefix]} is a file, not a directory"
            self._dirs.setdefault(prefix, name)
        path = "/".join(parts)
        if path in self._files:
            return f"{name} and {self._files[path]} are the same name when unzipped (case doesn't count everywhere)"
        if is_dir:
            self._dirs.setdefault(path, name)
        elif path in self._dirs:
            return f"{name}: a directory of the same name is in the ZIP ({self._dirs[path]})"
        else:
            self._files[path] = name
        return None


# --- the conversion's output size -----------------------------------------------------
# The repository pre-signs the parts for this bound before the ENCRES starts writing, so
# the conversion must stay within it. The ENCRES recompresses every entry with deflate,
# which makes at most zlib's compressBound of its uncompressed size. The plain ZIP's
# local headers repeat every name, so twice the central directory, plus the fixed parts of
# a local header (30), a data descriptor (24), a central record (46) and their ZIP64
# fields (20 + 28, within the 100 and the doubled directory), and the end records
# (ZIP64's 76 and the plain 22) cover the rest. The Crypt4GH writer adds its header and
# one nonce and MAC per segment.

SEGMENT_OVERHEAD = NONCE + MAC
C4GH_HEADER_BOUND = 1024  # one writer key and a margin
ZIP_ENTRY_OVERHEAD = 100
ZIP_END_BOUND = 98  # the ZIP64 end records and the end record


def deflate_bound(size: int) -> int:
    """Return zlib's ``compressBound``: the most deflate can make of ``size`` bytes.

    Copied from zlib, where at its default settings deflate's output is at most
    ``size`` plus about 0.03% plus 13 bytes. Each ``>> n`` is a cheap
    ``size / 2**n``: ``>> 12`` adds ~0.024%, ``>> 14`` ~0.006% and ``>> 25``
    ~0.000003% (one byte per 32 MiB); ``13`` is the fixed overhead. This is an
    upper bound, not an exact size: the ZIP here uses raw deflate, without zlib's
    wrapper, so the real output is a little smaller.
    """
    return size + (size >> 12) + (size >> 14) + (size >> 25) + 13


def conversion_size_bound(entry_sizes: Iterable[int], directory_size: int) -> int:
    """Return an upper bound of the Crypt4GH file a conversion writes, in bytes.

    ``entry_sizes`` are the entries' uncompressed sizes and ``directory_size``
    the central directory's length, both as the repository read them at
    inspection.
    """
    sizes = list(entry_sizes)
    data = sum(deflate_bound(size) for size in sizes)
    plain = data + 2 * directory_size + ZIP_ENTRY_OVERHEAD * len(sizes) + ZIP_END_BOUND
    return C4GH_HEADER_BOUND + plain + SEGMENT_OVERHEAD * (plain // SEGMENT + 1)
