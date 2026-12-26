"""
Mr D (mrdfood) — session persistence.

Why this exists:
  Mr D tokens live 30 minutes (iat → exp = 1800s, confirmed via live login).
  Without persistence, every run of any script that needs the auth-protected
  endpoints burns a fresh SMS OTP — unusable for anything cron-like, annoying
  for interactive use. This module saves (token, user_id, device_id, exp) to
  disk between runs so a script can resume up to the token's expiry. Password
  is NEVER written; only what the server has already issued.

File location default: ~/.mrd/session.json  (0600, owner-only)
Format:
  {
    "token":     "<JWT>",
    "user_id":   14450881,
    "device_id": "<32-char hex>",
    "exp":       1797208667,          # unix seconds, from the JWT
    "saved_at":  1797206900
  }

Typical use:
    from mrd_auth import MrDAuth
    from mrd_session import SessionStore

    store = SessionStore()                          # ~/.mrd/session.json
    auth = store.load_auth()                        # None if missing/expired
    if auth is None:
        auth = MrDAuth(email=..., password=...)
        try: auth.login()
        except OTPRequired: auth.login(otp=input("code: "))
        store.save(auth)
    # auth.token is live; use it with MrDClient.from_auth(auth)
"""
from __future__ import annotations

import base64
import json
import os
import stat
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Optional


DEFAULT_PATH = Path.home() / ".mrd" / "session.json"


class SessionError(Exception):
    """Raised when a saved session is corrupt or can't be read."""


def _jwt_exp(token: str) -> Optional[int]:
    """Pull `exp` out of the JWT without verifying. Returns unix seconds."""
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        claims = json.loads(base64.urlsafe_b64decode(payload))
        return int(claims["exp"])
    except Exception:
        return None


@dataclass
class SessionStore:
    """Read/write the on-disk session. Keyless, owner-readable only."""
    path: Path = DEFAULT_PATH
    # How many seconds before actual expiry to treat the token as dead.
    # 30s buffer accounts for clock skew + request-in-flight at the edge.
    safety_buffer_s: int = 30

    def save(self, auth) -> None:
        """Save an authenticated MrDAuth's session fields. Password untouched."""
        if not (auth.token and auth.user_id):
            raise SessionError("refusing to save unauthenticated auth")
        exp = _jwt_exp(auth.token)
        if exp is None:
            raise SessionError("token has no exp claim — won't save")
        data = {
            "token": auth.token,
            "user_id": auth.user_id,
            "device_id": auth.device_id,
            "exp": exp,
            "saved_at": int(time.time()),
        }
        self.path.parent.mkdir(parents=True, exist_ok=True)
        # Write to a temp file in the same dir, then rename — atomic on POSIX.
        # Open with explicit 0600 mode so there's no window where the file is
        # readable by other local users: writing via Path.write_text then
        # chmod leaves the token world-readable under a permissive umask until
        # the chmod lands.
        tmp = self.path.with_suffix(self.path.suffix + ".tmp")
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
        fd = os.open(str(tmp), flags, stat.S_IRUSR | stat.S_IWUSR)
        try:
            with os.fdopen(fd, "w") as f:
                json.dump(data, f, indent=2)
        except Exception:
            # If the write blew up mid-flight, don't leave a half-written tmp
            # next to the real file.
            try:
                tmp.unlink()
            except FileNotFoundError:
                pass
            raise
        tmp.replace(self.path)

    def load_raw(self) -> Optional[dict]:
        """Return the saved dict, or None if the file isn't there."""
        if not self.path.exists():
            return None
        try:
            return json.loads(self.path.read_text())
        except (OSError, json.JSONDecodeError) as e:
            raise SessionError(f"session file unreadable: {e}") from e

    def is_valid(self, data: Optional[dict] = None) -> bool:
        """True if the saved token hasn't expired (counting the safety buffer)."""
        if data is None:
            try:
                data = self.load_raw()
            except SessionError:
                return False
        if not data:
            return False
        exp = data.get("exp")
        if not isinstance(exp, int):
            return False
        return exp - self.safety_buffer_s > int(time.time())

    def load_auth(self):
        """
        Reconstruct an MrDAuth from disk if the saved session is still valid.
        Returns None when there's no file, the file is corrupt, or the token
        has expired. Raises SessionError for ambiguous cases (e.g. a file
        exists but is unreadable — the caller should decide to retry or
        force a fresh login).
        """
        from mrd_auth import MrDAuth  # late import — avoid circulars

        data = self.load_raw()
        if not data:
            return None
        if not self.is_valid(data):
            return None
        auth = MrDAuth(
            email="",         # we don't persist email; not needed post-login
            password="",      # NEVER persisted
            device_id=data["device_id"],
        )
        auth.token = data["token"]
        auth.user_id = data["user_id"]
        return auth

    def clear(self) -> None:
        """Delete the session file. No-op if it isn't there."""
        try:
            self.path.unlink()
        except FileNotFoundError:
            pass

    def seconds_remaining(self) -> Optional[int]:
        """How long the saved token has left, or None if no file."""
        try:
            data = self.load_raw()
        except SessionError:
            return None
        if not data:
            return None
        exp = data.get("exp")
        if not isinstance(exp, int):
            return None
        return max(0, exp - int(time.time()))
