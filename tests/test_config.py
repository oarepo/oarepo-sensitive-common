# SPDX-FileCopyrightText: 2026 CESNET z.s.p.o.
# SPDX-License-Identifier: MIT

"""Configuration helpers: every setting checked, errors naming it in full; key files of the right kind only."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    BestAvailableEncryption,
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

from oarepo_sensitive_common.config import (
    ConfigError,
    Table,
    check_issuer_audience,
    ed25519_private_file,
    ed25519_public_file,
    secret_file,
)

# --- Table ---------------------------------------------------------------------------

DATA = {
    "server": {"listen": "0.0.0.0:8080", "threads": 8, "proxies": ["10.0.0.1"], "url": "https://x.test"},
    "hsm": {"keys": {"repo-2026": {"public_key_file": "/k.pub"}}},
}


def root(data=DATA) -> Table:
    return Table(data, "", {"server", "hsm", "limits"})


def test_values():
    server = root().table("server", {"listen", "threads", "proxies", "url"})
    assert server.text("listen") == "0.0.0.0:8080"
    assert server.integer("threads", minimum=1) == 8
    assert server.text_list("proxies") == ("10.0.0.1",)
    assert server.url("url", {"https"}) == "https://x.test"
    assert server.text("trusted_proxy", "") == ""  # a default
    assert root().table("limits", {"max_checks"}, optional=True).integer("max_checks", 2, minimum=1) == 2


def test_key_tables():
    keys = root().table("hsm", {"keys"}).key_tables({"public_key_file"})
    assert list(keys) == ["repo-2026"]
    assert keys["repo-2026"].path("public_key_file") == Path("/k.pub")
    assert keys["repo-2026"].name("public_key_file") == "hsm.keys.repo-2026.public_key_file"


@pytest.mark.parametrize(
    ("read", "reason"),
    [
        (lambda: Table({"color": 1}, "", {"server"}), r"^the top level: unknown settings \['color'\]$"),
        (lambda: Table({"trusted_proxi": "x"}, "server", {"trusted_proxy"}), r"^server: unknown settings"),
        (lambda: Table("x", "server", set()), r"^server: must be a table$"),
        (lambda: root().table("missing", set()), r"^missing: required$"),
        (
            lambda: root().table("server", {"listen", "threads", "proxies", "url"}).text("host"),
            r"^server\.host: required$",
        ),
        (lambda: Table({"a": 1}, "s", {"a"}).text("a"), r"^s\.a: must be a string$"),
        (lambda: Table({"a": "8"}, "s", {"a"}).integer("a", minimum=1), r"^s\.a: must be an integer, at least 1$"),
        (lambda: Table({"a": True}, "s", {"a"}).integer("a", minimum=0), r"^s\.a: must be an integer"),
        (lambda: Table({"a": 0}, "s", {"a"}).integer("a", minimum=1), r"^s\.a: must be an integer, at least 1$"),
        (lambda: Table({"a": "x"}, "s", {"a"}).text_list("a"), r"^s\.a: must be a non-empty list of strings$"),
        (lambda: Table({"a": []}, "s", {"a"}).text_list("a"), r"^s\.a: must be a non-empty list"),
        (lambda: Table({"a": [1]}, "s", {"a"}).text_list("a"), r"^s\.a: must be a non-empty list"),
        (lambda: Table({"a": ""}, "s", {"a"}).path("a"), r"^s\.a: a path is required$"),
        (
            lambda: Table({"a": "http://x"}, "s", {"a"}).url("a", {"https"}),
            r"^s\.a: must be a URL starting with https://",
        ),
        (lambda: Table({"a": "x.test"}, "s", {"a"}).url("a", {"http", "https"}), r"http:// or https://"),
        (
            lambda: Table({"a": "encres"}, "s", {"a"}).issuer_audience("a"),
            r"^s\.a: must start with https://, got 'encres'$",
        ),
        (lambda: Table({"keys": {}}, "s", {"keys"}).key_tables(set()), r"^s\.keys: none configured$"),
        (lambda: Table({"keys": {"a/b": {}}}, "s", {"keys"}).key_tables(set()), r"^s\.keys: invalid key id 'a/b'$"),
        (lambda: Table({"keys": {"a": "AAAA"}}, "s", {"keys"}).key_tables(set()), r"^s\.keys\.a: must be a table$"),
        (
            lambda: Table({"keys": {"a": {"public_key": "AAAA"}}}, "s", {"keys"}).key_tables({"public_key_file"}),
            r"^s\.keys\.a: unknown settings \['public_key'\]$",
        ),
    ],
)
def test_refusals_name_the_setting(read, reason):
    with pytest.raises(ConfigError, match=reason):
        read()


FINGERPRINT_RE = re.compile(r"[0-9a-f]{64}")


def test_tables_with_other_names():
    """E.g. the HSM gateway's clients, named by fingerprint."""
    fingerprint = "ab" * 32
    clients = Table({"clients": {fingerprint: {"name": "e"}}}, "", {"clients"}).tables(
        "clients", {"name"}, id_re=FINGERPRINT_RE, what="fingerprint"
    )
    assert clients[fingerprint].text("name") == "e"
    with pytest.raises(ConfigError, match="invalid fingerprint 'AB'"):
        Table({"clients": {"AB": {}}}, "", {"clients"}).tables(
            "clients", set(), id_re=FINGERPRINT_RE, what="fingerprint"
        )


@pytest.mark.parametrize(
    "value",
    [
        "https://encres.example.org",
        "https://repo.test:8443/api/v1",
        "https://sensitive-repo.localhost",
        "https://a.b/x.y~z_1-2",
    ],
)
def test_issuer_audience_accepted(value):
    assert check_issuer_audience(value) == value


@pytest.mark.parametrize(
    ("value", "reason"),
    [
        (8443, "must be a string"),
        ("encres", "must start with https://"),
        ("http://encres.example.org", "must start with https://"),
        ("HTTPS://encres.example.org", "must be lowercase"),
        ("https://encres.example.org?", "plain form"),
        ("https://encres.example.org#", "plain form"),
        ("https://encres.example.org\n", "plain form"),
        ("https://encres.example.org?x=1", "no query or fragment"),
        ("https://encres.example.org#x", "no query or fragment"),
        ("https://user@encres.example.org", "no user"),
        ("https://", "host name"),
        ("https://-encres.example.org", "host name"),
        ("https://encres.example.org.", "host name"),
        ("https://encres_1.example.org", "host name"),
        ("https://[::1]", "host name"),
        ("https://encres.example.org:99999", "valid port"),
        ("https://encres.example.org:x", "valid port"),
        ("https://Encres.example.org", "must be lowercase"),
        ("https://encres.example.org/API", "must be lowercase"),
        ("https://encres.example.org:", "plain port"),
        ("https://encres.example.org:08443", "plain port"),
        ("https://encres.example.org/", "end with a slash"),
        ("https://encres.example.org/api/", "end with a slash"),
        ("https://encres.example.org//api", "plain path"),
        ("https://encres.example.org/a%20b", "plain path"),
    ],
)
def test_issuer_audience_refused(value, reason):
    """One spelling per party, because iss and aud are compared exactly; the error says which rule."""
    with pytest.raises(ValueError, match=reason):
        check_issuer_audience(value)


# --- key files -----------------------------------------------------------------------


def write(path: Path, data: bytes) -> Path:
    path.write_bytes(data)
    return path


def test_ed25519_files(tmp_path):
    key = Ed25519PrivateKey.generate()
    private = write(tmp_path / "k.key", key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    public = write(tmp_path / "k.pub", key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo))
    assert ed25519_public_file(public, "x") == key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    assert ed25519_private_file(str(private), "x").public_key() == key.public_key()
    table = Table({"public_key_file": str(public)}, "repository.keys.k", {"public_key_file"})
    assert table.key_file("public_key_file", ed25519_public_file) == ed25519_public_file(public, "x")


def test_wrong_public_key_files(tmp_path):
    x25519 = X25519PrivateKey.generate().public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    ed_private = Ed25519PrivateKey.generate().private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    with pytest.raises(ConfigError, match=r"^s\.k: can't read .*/missing\.pub: "):
        ed25519_public_file(tmp_path / "missing.pub", "s.k")
    with pytest.raises(ConfigError, match="is not a PEM public key"):
        ed25519_public_file(write(tmp_path / "a", b"not a key"), "s.k")
    with pytest.raises(ConfigError, match="is not an Ed25519 public key"):
        ed25519_public_file(write(tmp_path / "b", x25519), "s.k")
    with pytest.raises(ConfigError, match="is not a PEM public key"):  # a private key where a public one belongs
        ed25519_public_file(write(tmp_path / "c", ed_private), "s.k")


def test_wrong_private_key_files(tmp_path):
    key = Ed25519PrivateKey.generate()
    encrypted = key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, BestAvailableEncryption(b"pw"))
    x25519 = X25519PrivateKey.generate().private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    public = key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    with pytest.raises(ConfigError, match="is encrypted"):
        ed25519_private_file(write(tmp_path / "a", encrypted), "s.k")
    with pytest.raises(ConfigError, match="is not an Ed25519 private key"):
        ed25519_private_file(write(tmp_path / "b", x25519), "s.k")
    with pytest.raises(ConfigError, match="is not a PEM private key"):
        ed25519_private_file(write(tmp_path / "c", public), "s.k")


def test_secret_file(tmp_path):
    good = tmp_path / "code.key"
    good.write_text("ab" * 32 + "\n")
    assert secret_file(good, "x") == b"ab" * 32  # the newline isn't part of the key
    short = tmp_path / "short.key"
    short.write_text("too short\n")
    with pytest.raises(ConfigError, match="at least 32 bytes"):
        secret_file(short, "x")
    with pytest.raises(ConfigError, match="can't read"):
        secret_file(tmp_path / "missing", "x")
