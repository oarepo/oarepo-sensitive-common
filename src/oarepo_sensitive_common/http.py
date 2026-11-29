# SPDX-FileCopyrightText: 2026 CESNET z.s.p.o.
# SPDX-License-Identifier: MIT

"""Outgoing HTTP that all parts share: standard library, and never a redirect.

Every part POSTs signed messages and fetches pre-signed URLs from a URL the
configuration (or a signed message) named. A ``3xx`` from any of them would send
the request — with a body, or to a host nobody checked — somewhere else, so it is
an error everywhere.
"""

from __future__ import annotations

from typing import Any
from urllib.request import HTTPRedirectHandler


class NoRedirect(HTTPRedirectHandler):
    """Refuse every redirect: a 3xx becomes an ``HTTPError``, never a request elsewhere."""

    def redirect_request(self, *_args: Any, **_kwargs: Any) -> None:
        """Return ``None`` so the redirect is not followed."""
        return
