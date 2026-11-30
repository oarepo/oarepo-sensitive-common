# oarepo-sensitive-common

What the three parts of sensitive-data support must do the same way: the
repository (`oarepo-sensitive-data`), the ENCRES (`oarepo-sensitive-encres`) and the HSM
gateway (`oarepo-sensitive-c4gh-hsm`). They are deployed separately, so every rule
two of them must apply identically — how a token is signed and checked, the message
format, and the numbers of a format both count in — lives here, once.

| Module | Contents |
|---|---|
| `jws` | `sign()`, `verify()` and `verify_kid()`: every signed token, EdDSA compact JWS on PyJWT, with the shared rules (size cap, header fields, `typ`, `kid`, `aud`, `exp`, `iat`, a lifetime of at most `MAX_LIFETIME`, clock allowance) and fixed, loggable refusal reasons |
| `messages` | the format between the parts: message types (`typ`), audit ids, key-use grants (`grant_claims()`, `check_grant()`), requests and their answers (`sign_request()`, `verify_request()`, `sign_answer()`, `verify_answer()`: `iss`, `aud`, `jti` / `req`), single-use codes with their expiry and MAC (`new_code()`, `check_code()`, `CODE_RE`, the kinds `DOWNLOAD_CODE` and `PASSWORD_CODE`) and speculative requests (`is_speculative()`), the Crypt4GH header limits (`C4GH_MAX_*`), `parts_digest()` for a conversion's result, and `is_low_order()` for X25519 points |
| `zip` | what both sides of a ZIP conversion must agree on: the limits (entries, uncompressed size, ratio, central directory, ZipCrypto size: `ZIP_MAX_*`, `ZIP_ZIPCRYPTO_MAX`), the format's flags and methods (`ENCRYPTED_FLAG`, `UTF8_FLAG`, `AES_METHOD`, `CONVERTIBLE_METHODS`, `UNIX_SYSTEM`), the name rules the converted ZIP must satisfy (`name_problem()`, `NameSet`), and the conversion's output size bound (`deflate_bound()`, `conversion_size_bound()`) |
| `c4gh` | the Crypt4GH container's fixed sizes both sides count in: `MAGIC`, `VERSION`, `PREAMBLE`, `SEGMENT`, `NONCE`, `MAC`, `KEY` |
| `http` | `NoRedirect`: outgoing HTTP that never follows a redirect (a 3xx is an error, not a request elsewhere) |
| `config` | `Table` (one TOML table, unknown settings refused, errors naming the setting), `check_issuer_audience()`, `KEY_ID_RE`, Ed25519 PEM key files, shared secrets (`secret_file()`) |

Dependencies: `cryptography` and `PyJWT` only, so the HSM gateway stays minimal.

## Concepts

**The parts.** Sensitive files are stored encrypted with Crypt4GH, for the
repository's key.

- The **repository** (an Invenio extension) stores the files and decides who
  may read them.
- The **ENCRES** (encryption and re-encryption service) checks each upload
  (that it decrypts with the repository's key) and rebuilds a file's Crypt4GH
  header for each requester. The data blocks stay as they are: the requester
  downloads them from storage directly.
- The **HSM gateway** holds the repository's private keys and does only one
  thing with them: the key agreement (ECDH) that opening a header needs.

They are separate services and trust each other only through signed tokens.

**Signed tokens.** Every token is a compact JWS signed with Ed25519 (`jws`), and
each kind has its own `typ` (`messages`):

| Token | From → to | `typ` |
|---|---|---|
| Key-use grant | repository → HSM gateway (carried by the ENCRES) | `hsm-grant+jwt` |
| Check request / result | repository → ENCRES / ENCRES → repository | `encres-check+jwt` / `encres-check-result+jwt` |
| Resolve request / resolution | ENCRES → repository / repository → ENCRES | `encres-resolve+jwt` / `encres-resolution+jwt` |
| Convert resolve request / conversion | ENCRES → repository / repository → ENCRES | `encres-convert-resolve+jwt` / `encres-conversion+jwt` |
| Convert parts request / answer | ENCRES → repository / repository → ENCRES | `encres-convert-parts+jwt` / `encres-convert-parts-answer+jwt` |
| Convert result | ENCRES → repository | `encres-convert-result+jwt` |

A receiver trusts a fixed set of the sender's public keys, chosen by `kid`;
two are configured while a key is being replaced.

**Key-use grants.** The HSM gateway does an ECDH only with a grant: a token from
the repository that names one operation (`rid`, its audit id) and the writer
points (`pts`) of the one file it is for, valid for a few minutes. So a
compromised ENCRES can't open the headers of other files. `grant_claims()`
builds one; `check_grant()` checks a verified one against the request.

**ZIP conversion.** A depositor who can't produce Crypt4GH may upload a
password-protected ZIP (AES, or the legacy ZipCrypto). The repository inspects its
central directory without the password, but only the ENCRES may see the plaintext,
so the browser sends the password straight to the ENCRES with a single-use code.
The ENCRES uses the code up with the repository, decrypts the entries, and writes
them as a plain ZIP encrypted as Crypt4GH for the repository's key; the original is
deleted. The `zip` module holds what both sides must agree on for that: the limits
applied at inspection and again at conversion, the entry flags and methods, the
rule for a safe entry name, and an upper bound of the output's size (the repository
pre-signs the upload parts for it). `c4gh` holds the container's fixed sizes, and
`messages` the digest of the uploaded parts (`parts_digest()`) that the result
carries instead of every ETag.

**Audit ids** name one operation in the logs of all three parts:
`chk:<file id>` for an integrity check, `dl:<ticket id>` for a download,
`cnv:<file id>` for the conversion of an encrypted ZIP,
`encres:public-key` for reading a key's public key. The ENCRES sends it to the
HSM gateway as `X-Request-Id`, and the grant must carry the same one.

**Identities** (`iss`, `aud`) are https URLs, one per part and instance, e.g.
`https://encres.example.org`. They are compared as exact strings, so
`check_issuer_audience()` accepts one spelling only: lowercase, no trailing
slash, query, fragment or user. A URL here names a party; nothing is fetched
from it.

**Key files.** Key material is only ever in files that a configuration names,
never pasted into it. Ed25519 keys are PEM files, as `openssl genpkey` and
`openssl pkey -pubout` write them.

**Versions.** The parts are deployed separately, so this package's version
says which of them understand each other. A change to `jws`, `messages`, `zip` or
`c4gh` changes something the parts must agree on: a new minor version, and all
three are updated together. An incompatible change is a new major version.

## Develop

The same tooling as the other oarepo libraries (`run.sh`, which wraps `oarepo-cli library`):

```sh
./run.sh venv                    # .venv with the "tests" extra
./run.sh test --skip-services    # no services needed
./run.sh lint                    # ruff (fix), ty, license headers; ./run.sh check doesn't fix
./run.sh docs                    # API documentation into build/docs
```

Keys in the tests are generated per run and deleted with their test.

## Release

As for the other oarepo libraries: the workflows in `.github/workflows` call the
shared ones in `oarepo/oarepo`. Publishing a GitHub release `vX.Y.Z` runs the
tests and lint, writes the version into `pyproject.toml` and commits it, builds
the package and uploads it to PyPI. A new major version is refused there: change
it in `pyproject.toml` first.

The `oarepo-ci` extra in `pyproject.toml` only gives the shared workflows an
OARepo version for their matrix; it is never installed.
