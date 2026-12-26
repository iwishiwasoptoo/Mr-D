"""
Mr D (mrdfood) account manager — auth module (v2).

Fixes in this version:
  • login() distinguishes wrong password (InvalidCredentials) from OTP needed
    (OTPRequired) by inspecting the server's error_code instead of HTTP status
    alone. Previously every 401 on first attempt was treated as OTPRequired,
    which would eventually lock the account on wrong-password retry loops.
  • password is zeroed after successful login so tracebacks can't leak it.
  • Config and exceptions come from mrd_common — one place to update when
    Mr D bumps the WEB_APP client version.
  • Error messages use safe_error_summary — no trace_ids in logs.

How it works:
  login-flow probes which sign-in methods the account allows, then login POSTs
  email+password. If the account requires a one-time PIN, OTPRequired is raised
  — the caller prompts for the SMS code and calls login(otp="1234") again.
  Success returns the Bearer JWT; its `sub` claim is the numeric user_id, so no
  separate "who am I" call is needed. Tokens live 30 minutes — re-login when
  AuthExpired is raised anywhere downstream.
"""
from __future__ import annotations

import base64
import json
import uuid
from dataclasses import dataclass, field
from typing import Any, Optional

import requests

from mrd_common import (
    AUTH_BASE, CLIENT_HEADERS, OTP_REQUIRED_CODES,
    InvalidCredentials, OTPRequired, MrDError,
    safe_error_summary,
)

# The exact flow list the web app advertises. Keep as-is unless you add OAuth.
SUPPORTED_FLOWS = [
    {"flow": "SIGN_IN", "method": "BASIC"},
    {"flow": "SIGN_IN", "method": "CREATE_PASSWORD"},
    {"flow": "SIGN_UP", "method": "BASIC"},
    {"flow": "SIGN_IN", "method": "OAUTH", "provider": "google"},
    {"flow": "SIGN_UP", "method": "OAUTH", "provider": "google"},
    {"flow": "SIGN_IN", "method": "LINK_OAUTH_ACCOUNT", "provider": "google"},
]


def _decode_user_id(token: str) -> Optional[int]:
    """Pull `sub` out of the JWT payload without verifying (we don't hold the key)."""
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)  # pad base64
        claims = json.loads(base64.urlsafe_b64decode(payload))
        return int(claims["sub"])
    except Exception:
        return None


def _extract_token(data: dict) -> Optional[str]:
    """Try the known places the login response might carry the JWT. If this
    comes back None, log `data` once so we can see the real shape and lock it."""
    return (
        data.get("token")
        or data.get("access_token")
        or (data.get("data") or {}).get("token")
        or (data.get("result") or {}).get("token")
        or (data.get("session") or {}).get("token")
    )


@dataclass
class MrDAuth:
    email: str
    password: str
    device_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    session: requests.Session = field(default_factory=requests.Session)

    token: Optional[str] = None
    user_id: Optional[int] = None

    def _headers(self) -> dict:
        return {**CLIENT_HEADERS,
                "content-type": "application/json",
                "x-device-id": self.device_id}

    def login_flow(self) -> Any:
        """Probe available sign-in methods for this email (optional but matches web)."""
        r = self.session.post(
            f"{AUTH_BASE}/v1/auth/login-flow",
            headers=self._headers(),
            data=json.dumps({"email": self.email,
                             "supported_flows": SUPPORTED_FLOWS}),
            timeout=20,
        )
        r.raise_for_status()
        return r.json()

    def login(self, otp: Optional[str] = None, channel: str = "SMS") -> str:
        """
        Sign in. Without otp this is the first attempt; raises:
          - OTPRequired         → caller should prompt for SMS code and retry
          - InvalidCredentials  → email/password wrong (don't retry blindly)
        On success the JWT + user_id are stored and the token is returned.
        """
        body = {
            "email": self.email,
            "password": self.password,
            "verification_channel": channel if otp else "",
            "verification_token": otp or "",
        }
        r = self.session.post(
            f"{AUTH_BASE}/v1/auth/login",
            headers=self._headers(),
            data=json.dumps(body),
            timeout=20,
        )

        # Auth-ish failure: branch on the server-provided error_code, not status.
        # Mr D uses 441 (non-standard) for "OTP verification required" in addition
        # to the usual 401/403/428 — confirmed via live probe against prod.
        if r.status_code in (401, 403, 428, 441):
            try:
                code = (r.json().get("error") or {}).get("error_code")
            except Exception:
                code = None
            summary = safe_error_summary(r)
            if code in OTP_REQUIRED_CODES and not otp:
                raise OTPRequired(summary)
            # Everything else at this status range is either "wrong password"
            # or "bad OTP" — both are user credential errors, not retry-able
            # without the user intervening.
            raise InvalidCredentials(summary)

        r.raise_for_status()
        data = r.json() or {}

        token = _extract_token(data)
        if not token:
            # MrDError subclass so callers catching MrDError don't miss this
            # on a Mr D response-shape change. Named through the base class
            # to avoid proliferating exception types for one failure mode.
            raise MrDError(
                f"login ok but no token in response; keys were: {list(data)}"
            )

        self.token = token
        self.user_id = _decode_user_id(token)
        # Wipe password: once we have a token, there's no reason to hold it in
        # memory any longer than necessary. Protects tracebacks and repr().
        self.password = ""
        return token

    # Make __repr__ safe just in case — never show the password field.
    def __repr__(self) -> str:
        return (f"MrDAuth(email={self.email!r}, "
                f"device_id={self.device_id!r}, "
                f"user_id={self.user_id!r}, "
                f"token={'<set>' if self.token else None})")


# ---- demo -------------------------------------------------------------------
if __name__ == "__main__":
    import getpass

    auth = MrDAuth(
        email=input("email: ").strip(),
        password=getpass.getpass("password: "),
    )
    try:
        auth.login()
    except OTPRequired as e:
        print("PIN sent:", e)
        auth.login(otp=input("SMS code: ").strip())
    except InvalidCredentials as e:
        print("bad credentials:", e)
        raise SystemExit(1)

    print("user_id:", auth.user_id)
    print("token acquired:", bool(auth.token))
