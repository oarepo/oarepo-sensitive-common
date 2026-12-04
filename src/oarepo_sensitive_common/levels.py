# SPDX-FileCopyrightText: 2026 CESNET z.s.p.o.
# SPDX-License-Identifier: MIT

"""The security levels: what each one lets in and out. The repository and the ENCRES import this table."""

from __future__ import annotations

LEVELS = ("ultra_secure", "secure", "medium", "low", "ultra_low")  # strictest first
DEFAULT = LEVELS[0]

ZIP_AES_IN = "zip_aes_in"  # AES-encrypted ZIP uploads, converted to Crypt4GH
ZIP_CRYPTO_IN = "zip_crypto_in"  # ZipCrypto (legacy) ZIP uploads, converted to Crypt4GH
SESSION_KEY_OUT = "session_key_out"  # downloads for a per-download key instead of the profile key
PLAIN_IN = "plain_in"  # server-side plaintext uploads (fallback, not planned)
PLAIN_OUT = "plain_out"  # the user may receive plaintext (the browser's "decrypted" download)

_ADDED = {  # what each level adds to the stricter ones
    "ultra_secure": frozenset(),
    "secure": frozenset({ZIP_AES_IN, SESSION_KEY_OUT}),
    "medium": frozenset({ZIP_CRYPTO_IN}),
    "low": frozenset({PLAIN_IN}),
    "ultra_low": frozenset({PLAIN_OUT}),
}


def check_level(value: object) -> str:
    """Return ``value`` if it's a level name; raise ``ValueError`` otherwise."""
    if not isinstance(value, str) or value not in LEVELS:
        raise ValueError(f"must be one of {', '.join(LEVELS)}")
    return value


def allows(level: str, capability: str) -> bool:
    """Whether ``level`` allows ``capability`` (a level allows everything the stricter ones do)."""
    return any(capability in _ADDED[name] for name in LEVELS[: LEVELS.index(level) + 1])


def stricter(a: str, b: str) -> str:
    """Return the stricter of two levels."""
    return LEVELS[min(LEVELS.index(a), LEVELS.index(b))]


def formats(level: str) -> tuple[str, ...]:
    """Return the upload formats ``level`` enables."""
    return ("c4gh", "zip") if allows(level, ZIP_AES_IN) else ("c4gh",)
