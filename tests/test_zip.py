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
    NameSet,
    conversion_size_bound,
    deflate_bound,
    name_problem,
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


@pytest.mark.parametrize("name", ["a.txt", "dir/a.txt", "a b/c.txt", "ünïcode.txt", "..a/b.txt"])
def test_safe_names_are_accepted(name):
    """Names that stay inside the directory: relative, no drive, no NUL, no '..' component."""
    assert name_problem(name) is None


@pytest.mark.parametrize(
    ("name", "reason"),
    [
        ("a\x00.txt", "NUL byte"),
        ("/etc/passwd", "must be relative"),
        ("../x", "must not contain '..'"),
        ("dir/../../x", "must not contain '..'"),
        ("C:\\x", "drive letter"),
        ("\\\\server\\share\\x", "must be relative"),
        ("a.txt:hidden", "':'"),
    ],
)
def test_unsafe_names_are_refused(name, reason):
    """A name that would write outside the directory is refused with the reason."""
    assert reason in (name_problem(name) or "")


def test_the_size_bound_grows_with_the_entries():
    """More or larger entries, a larger central directory: a larger bound, never a smaller one."""
    small = conversion_size_bound([100], 200)
    assert conversion_size_bound([1000], 200) > small
    assert conversion_size_bound([100, 100], 200) > small
    assert conversion_size_bound([100], 400) > small


def test_the_size_bound_covers_deflate_at_its_worst():
    """The bound is above what deflate can make of the entries, plus the directory and the Crypt4GH overhead."""
    sizes = [0, 1, 1000, 1 << 20]
    directory = 500
    bound = conversion_size_bound(sizes, directory)
    assert bound > sum(deflate_bound(size) for size in sizes) + 2 * directory
    assert deflate_bound(0) == 13  # zlib's compressBound of nothing: a valid, tiny bound


@pytest.mark.parametrize(
    "entries",
    [
        [("A.txt", False), ("a.txt", False)],  # case
        [("d/x", False), ("D/X", False)],
        [("caf\u00e9", False), ("cafe\u0301", False)],  # NFC and NFD
        [("a", False), ("a/b", False)],  # a file, then a directory of the same path
        [("a/b", False), ("a", False)],
        [("a/", True), ("A", False)],
        [("a", False), ("a/", True)],
        [("a\\b", False), ("a/b", False)],
    ],
)
def test_clashing_names_are_refused(entries):
    names = NameSet()
    *first, (last, is_dir) = entries
    assert all(names.add(name, is_dir=d) is None for name, d in first)
    assert names.add(last, is_dir=is_dir)


def test_distinct_names_are_accepted():
    names = NameSet()
    for name, is_dir in [("a/", True), ("A/", True), ("a/b.txt", False), ("a/c.txt", False), ("ab", False)]:
        assert names.add(name, is_dir=is_dir) is None
