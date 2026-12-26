"""
Mr D (mrdfood) — shared constants and exceptions.

Single source of truth for API config and error types. Both mrd_auth and
mrd_browse import from here, so a client-version bump is one edit.
"""
from __future__ import annotations

API_BASE = "https://api.mrdfood.com"
AUTH_BASE = "https://ca-api.mrdfood.com"
WEB_BASE = "https://www.mrd.com"
API_KEY = "8991c720-203f-4e18-af78-d4b32aa49005"

CLIENT_HEADERS = {
    "accept": "application/json",
    "origin": WEB_BASE,
    "referer": f"{WEB_BASE}/",
    "x-api-key": API_KEY,
    "x-client-id": "WEB_APP",
    "x-client-version": "v2.32.2",
    "x-client-build-number": "224000",
    "x-platform-version": (
        "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/137.0.0.0 Mobile Safari/537.36"
    ),
}

# Known Mr D error codes that mean "your bearer is bad".
AUTH_EXPIRED_CODES = frozenset({
    "INVALID_TOKEN",            # ca-api.mrdfood.com, bearer missing/bad
    "INVALID_CONSUMER_CLIENT",  # api.mrdfood.com, bearer missing
    "INVALID_CREDENTIALS",      # ca-api on POSTs with no bearer
})

# Error codes that mean the login needs an additional factor.
# OTP_REQUIRED is the most common; include the common alternatives too.
OTP_REQUIRED_CODES = frozenset({
    "OTP_REQUIRED",
    "VERIFICATION_REQUIRED",
    "MFA_REQUIRED",
    "TWO_FACTOR_REQUIRED",
})


class MrDError(Exception):
    """Base for all Mr D client errors."""


class InvalidCredentials(MrDError):
    """The email/password combination was rejected."""


class OTPRequired(MrDError):
    """The login requires a one-time PIN. Call login() again with otp=."""


class AuthExpired(MrDError):
    """The Bearer token is missing, invalid, or expired."""


def safe_error_summary(resp) -> str:
    """Compact, log-safe summary of an error response: code + friendly message
    only. Omits trace_ids, nested payloads, and anything else that could leak."""
    try:
        err = (resp.json() or {}).get("error", {}) or {}
        code = err.get("error_code") or "UNKNOWN"
        msg = err.get("friendly_message") or ""
        return f"{code}: {msg}".strip(": ").strip() or f"HTTP {resp.status_code}"
    except Exception:
        return f"HTTP {resp.status_code}"
