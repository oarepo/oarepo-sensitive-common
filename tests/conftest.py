# SPDX-FileCopyrightText: 2026 CESNET z.s.p.o.
# SPDX-License-Identifier: MIT

"""Keys are generated for each run and never stored."""

from __future__ import annotations

import tempfile
from pathlib import Path

import pytest


@pytest.fixture
def tmp_path():
    """Override pytest's tmp_path: deleted as soon as the test finishes, so no generated key outlives it."""
    with tempfile.TemporaryDirectory(prefix="sensitive-common-test-") as d:
        yield Path(d)
