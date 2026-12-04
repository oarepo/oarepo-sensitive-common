# SPDX-FileCopyrightText: 2026 CESNET z.s.p.o.
# SPDX-License-Identifier: MIT

"""The security level table: what each level lets in and out."""

from __future__ import annotations

import pytest

from oarepo_sensitive_common import levels

CAPABILITIES = (levels.ZIP_AES_IN, levels.ZIP_CRYPTO_IN, levels.SESSION_KEY_OUT, levels.PLAIN_IN, levels.PLAIN_OUT)

ALLOWED = {
    "ultra_secure": set(),
    "secure": {levels.ZIP_AES_IN, levels.SESSION_KEY_OUT},
    "medium": {levels.ZIP_AES_IN, levels.ZIP_CRYPTO_IN, levels.SESSION_KEY_OUT},
    "low": {levels.ZIP_AES_IN, levels.ZIP_CRYPTO_IN, levels.SESSION_KEY_OUT, levels.PLAIN_IN},
    "ultra_low": set(CAPABILITIES),
}


@pytest.mark.parametrize(("level", "capability"), [(level, c) for level in levels.LEVELS for c in CAPABILITIES])
def test_allows_each_level_and_capability(level, capability):
    assert levels.allows(level, capability) is (capability in ALLOWED[level])


def test_levels_are_monotonic():
    """If a level allows something, every less strict level does too."""
    for capability in CAPABILITIES:
        allowed = [levels.allows(level, capability) for level in levels.LEVELS]
        assert allowed == sorted(allowed), capability


@pytest.mark.parametrize("a", levels.LEVELS)
@pytest.mark.parametrize("b", levels.LEVELS)
def test_stricter_every_pair(a, b):
    """The stricter of two levels, in either order."""
    expected = levels.LEVELS[min(levels.LEVELS.index(a), levels.LEVELS.index(b))]
    assert levels.stricter(a, b) == expected == levels.stricter(b, a)


@pytest.mark.parametrize("value", ["ultra", "", 1, None])
def test_check_level_refuses_unknown_values(value):
    with pytest.raises(ValueError, match="must be one of"):
        levels.check_level(value)


@pytest.mark.parametrize("level", levels.LEVELS)
def test_check_level_accepts_every_level(level):
    assert levels.check_level(level) == level


@pytest.mark.parametrize(
    ("level", "expected"),
    [
        ("ultra_secure", ("c4gh",)),
        ("secure", ("c4gh", "zip")),
        ("medium", ("c4gh", "zip")),
        ("low", ("c4gh", "zip")),
        ("ultra_low", ("c4gh", "zip")),
    ],
)
def test_formats(level, expected):
    assert levels.formats(level) == expected
