# SPDX-FileCopyrightText: 2026 CESNET z.s.p.o.
# SPDX-License-Identifier: MIT

"""The ZIP limits: the repository applies them at inspection, the ENCRES again at conversion."""

from __future__ import annotations

import pytest

from oarepo_sensitive_common.zip import (
    ZIP_MAX_CENTRAL_DIRECTORY,
    ZIP_MAX_ENTRIES,
    ZIP_MAX_RATIO,
    ZIP_MAX_TOTAL_UNCOMPRESSED,
    ZIP_ZIPCRYPTO_MAX,
)

LIMITS = [
    ("ZIP_MAX_ENTRIES", ZIP_MAX_ENTRIES),
    ("ZIP_MAX_TOTAL_UNCOMPRESSED", ZIP_MAX_TOTAL_UNCOMPRESSED),
    ("ZIP_MAX_RATIO", ZIP_MAX_RATIO),
    ("ZIP_MAX_CENTRAL_DIRECTORY", ZIP_MAX_CENTRAL_DIRECTORY),
    ("ZIP_ZIPCRYPTO_MAX", ZIP_ZIPCRYPTO_MAX),
]


@pytest.mark.parametrize(("name", "value"), LIMITS)
def test_limits_are_positive(name, value):
    """A limit of zero or less would refuse every ZIP; the name says which one."""
    assert value > 0, name
