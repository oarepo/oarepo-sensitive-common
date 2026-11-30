# SPDX-FileCopyrightText: 2026 CESNET z.s.p.o.
# SPDX-License-Identifier: MIT

"""Configuration helpers: reading TOML tables, identities, key files.

Key material is only ever in files, which a configuration names; it is never
pasted into one. Ed25519 keys are PEM files, as ``openssl genpkey`` and
``openssl pkey -pubout`` write them.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit, urlunsplit

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
    load_pem_private_key,
    load_pem_public_key,
)

if TYPE_CHECKING:
    from collections.abc import Callable

# key ids: kids of signed tokens, key ids in the HSM gateway's URL paths
KEY_ID_RE = re.compile(r"[A-Za-z0-9_-]{1,64}")

_REQUIRED: Any = object()


class ConfigError(Exception):
    """The configuration is not usable; the message says why, naming the setting."""


_HOST_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789.-")
_PATH_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789/._~-")


def _require(condition: object, reason: str) -> None:
    """Raise ``ValueError(reason)`` unless ``condition`` holds (unlike ``assert``, never skipped)."""
    if not condition:
        raise ValueError(reason)


def check_issuer_audience(value: object) -> str:
    """Return ``value`` if it is a valid ``iss`` / ``aud``; raise ``ValueError`` saying which rule it breaks.

    The repository, the ENCRES and the HSM gateway are named by https URLs. They
    are compared exactly, so only one spelling is accepted: all lowercase,
    optional port and path, no trailing slash, query, fragment or user. A URL
    here is an identifier, not the address the part is reached at.

    The rules are checked in this order; each may rely on the ones before it.
    """
    if not isinstance(value, str):  # a plain if, so type checkers know value is a str below
        raise ValueError("must be a string")  # noqa: TRY004 - every refusal is a ValueError, which callers catch
    _require(value == value.lower(), "must be lowercase")  # first: then no part needs its own case check
    _require(value.startswith("https://"), "must start with https://")
    parts = urlsplit(value)
    # urlsplit drops e.g. a bare "?" or "#", tabs and newlines
    _require(
        urlunsplit(parts) == value, "must be written in its plain form (no empty query or fragment, no whitespace)"
    )
    _require(not parts.query and not parts.fragment, "must have no query or fragment")
    _require(parts.username is None and parts.password is None, "must have no user")
    host = parts.hostname or ""
    _require(
        host and host[0] not in ".-" and host[-1] not in ".-" and set(host) <= _HOST_CHARS,
        "must have a host name of letters, digits, dots and hyphens",
    )
    try:
        port = parts.port  # raises for a port that isn't a number in range
    except ValueError:
        raise ValueError("must have a valid port") from None
    _require(parts.netloc == (host if port is None else f"{host}:{port}"), "must have a plain port")
    _require(not parts.path.endswith("/"), "must not end with a slash")
    _require(
        "//" not in parts.path and set(parts.path) <= _PATH_CHARS,
        "must have a plain path (lowercase letters, digits and ._~- between single slashes)",
    )
    return value


class Table:
    """One TOML table and where it is (e.g. ``hsm.keys.repo-2026``), so every error names the setting.

    Unknown settings are refused, so a misspelled one isn't silently left at its default.
    """

    def __init__(self, data: Any, path: str, allowed: set[str]) -> None:
        """Wrap ``data`` (a parsed TOML table) found at ``path``; settings other than ``allowed`` are refused."""
        if not isinstance(data, dict):
            raise ConfigError(f"{path}: must be a table")
        unknown = set(data) - allowed
        if unknown:
            raise ConfigError(f"{path or 'the top level'}: unknown settings {sorted(unknown)}")
        self.data = data
        self.where = path

    def name(self, key: str) -> str:
        """Return the full name of a setting in this table, e.g. ``hsm.url``."""
        return f"{self.where}.{key}" if self.where else key

    def _get(self, key: str, default: Any) -> Any:
        if key in self.data:
            return self.data[key]
        if default is _REQUIRED:
            raise ConfigError(f"{self.name(key)}: required")
        return default

    def table(self, key: str, allowed: set[str], *, optional: bool = False) -> Table:
        """Return a sub-table; with ``optional``, a missing one is empty."""
        return Table(self._get(key, {} if optional else _REQUIRED), self.name(key), allowed)

    def tables(
        self, key: str, allowed: set[str], *, id_re: re.Pattern[str] = KEY_ID_RE, what: str = "id"
    ) -> dict[str, Table]:
        """Return the sub-tables of ``key``, by their name, which must match ``id_re``; at least one."""
        data = self._get(key, _REQUIRED)
        if not isinstance(data, dict) or not data:
            raise ConfigError(f"{self.name(key)}: none configured")
        for name in data:
            if not id_re.fullmatch(name):
                raise ConfigError(f"{self.name(key)}: invalid {what} {name!r}")
        return {name: Table(entry, f"{self.name(key)}.{name}", allowed) for name, entry in data.items()}

    def key_tables(self, allowed: set[str]) -> dict[str, Table]:
        """Return the ``keys`` sub-tables, by key id; at least one."""
        return self.tables("keys", allowed, what="key id")

    def text(self, key: str, default: Any = _REQUIRED) -> str:
        """Return a string setting; without ``default``, it is required."""
        value = self._get(key, default)
        if not isinstance(value, str):
            raise ConfigError(f"{self.name(key)}: must be a string")
        return value

    def integer(self, key: str, default: Any = _REQUIRED, *, minimum: int) -> int:
        """Return an integer setting of at least ``minimum`` (``true`` and ``false`` aren't integers here)."""
        value = self._get(key, default)
        if not isinstance(value, int) or isinstance(value, bool) or value < minimum:
            raise ConfigError(f"{self.name(key)}: must be an integer, at least {minimum}")
        return value

    def text_list(self, key: str, default: Any = _REQUIRED) -> tuple[str, ...]:
        """Return a non-empty list of strings."""
        value = self._get(key, default)
        if not isinstance(value, list) or not value or not all(isinstance(v, str) for v in value):
            raise ConfigError(f"{self.name(key)}: must be a non-empty list of strings")
        return tuple(value)

    def path(self, key: str) -> Path:
        """Return a non-empty path."""
        value = self.text(key)
        if not value:
            raise ConfigError(f"{self.name(key)}: a path is required")
        return Path(value)

    def issuer_audience(self, key: str) -> str:
        """Return an ``iss`` / ``aud`` value.

        The rules are those of [`check_issuer_audience`][oarepo_sensitive_common.config.check_issuer_audience].
        """
        value = self.text(key)
        try:
            return check_issuer_audience(value)
        except ValueError as e:
            raise ConfigError(f"{self.name(key)}: {e}, got {value!r}") from None

    def url(self, key: str, schemes: set[str]) -> str:
        """Return a URL with one of ``schemes`` and a host."""
        value = self.text(key)
        parts = urlsplit(value)
        if parts.scheme not in schemes or not parts.netloc:
            starts = " or ".join(f"{scheme}://" for scheme in sorted(schemes))
            raise ConfigError(f"{self.name(key)}: must be a URL starting with {starts}, got {value!r}")
        return value

    def key_file[T](self, key: str, load: Callable[[Path, str], T]) -> T:
        """Read the key file named by ``key`` with ``load``.

        ``load`` reads one kind of key file, e.g.
        [`ed25519_public_file`][oarepo_sensitive_common.config.ed25519_public_file].
        """
        return load(self.path(key), self.name(key))


# --- key files -------------------------------------------------------------------------


def read_file(path: str | Path, what: str) -> bytes:
    """Return the bytes of ``path``; ``what`` names the setting in the error."""
    try:
        return Path(path).read_bytes()
    except OSError as e:
        raise ConfigError(f"{what}: can't read {path}: {e.strerror}") from None


def ed25519_public_file(path: str | Path, what: str) -> bytes:
    """Return the raw 32 bytes of the Ed25519 public key in a PEM file."""
    try:
        key = load_pem_public_key(read_file(path, what))
    except ValueError:
        raise ConfigError(f"{what}: {path} is not a PEM public key") from None
    if not isinstance(key, Ed25519PublicKey):
        raise ConfigError(f"{what}: {path} is not an Ed25519 public key")
    return key.public_bytes(Encoding.Raw, PublicFormat.Raw)


def ed25519_private_file(path: str | Path, what: str) -> Ed25519PrivateKey:
    """Return the Ed25519 private key in an unencrypted PEM file."""
    try:
        key = load_pem_private_key(read_file(path, what), password=None)
    except TypeError:
        raise ConfigError(f"{what}: {path} is encrypted; it must be readable without a password") from None
    except ValueError:
        raise ConfigError(f"{what}: {path} is not a PEM private key") from None
    if not isinstance(key, Ed25519PrivateKey):
        raise ConfigError(f"{what}: {path} is not an Ed25519 private key")
    return key


def secret_file(path: str | Path, what: str) -> bytes:
    """Return a shared secret (e.g. the code key, ``openssl rand -hex 32``): the file's bytes, whitespace stripped.

    At least 32 bytes; anything shorter is refused, so an empty or truncated file
    never becomes a key.
    """
    secret = read_file(path, what).strip()
    if len(secret) < 32:  # noqa: PLR2004 - messages.CODE_KEY_MIN; config must not import messages' crypto
        raise ConfigError(f"{what}: {path} must hold at least 32 bytes of secret")
    return secret
