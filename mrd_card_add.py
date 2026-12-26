#!/usr/bin/env python3
"""
mrd_card_add.py — add a card to Mr D with browser-side tokenization
                  and a Python-side submit.

How it fits together
--------------------
PayU / Evervault tokenize the card in a page they control; that part
can't live in Python without reimplementing their vault's crypto,
which this project does not do. What CAN live in Python is the
actual POST to Mr D's /restaurant/v2/secure_fields_form_submit —
that's just HTTPS + JSON + a bearer token.

So this script:
  1. Reuses (or creates) your saved Python session via SessionStore.
  2. Launches Chromium with a persistent profile — you sign in once,
     the browser keeps the cookies for next time.
  3. Opens the Mr D "add card" page and intercepts the outgoing
     POST to /secure_fields_form_submit. The Evervault/PayU JS has
     already tokenized the card by then; the POST body carries the
     token in its `response` field. We capture that body and ABORT
     the browser's POST, so nothing of ours hits the network from
     Chromium.
  4. Calls MrDClient.submit_tokenized_card() from Python with the
     captured body. That's the real submit — pure requests over
     HTTPS, under a bearer we own.
  5. If the response has a 3DS redirect_url, the same Chromium
     window is navigated there so you can finish 3DS. We watch for
     the PayU callback URL and parse it into succeeded / failed.

Install once:
    pip install playwright
    python -m playwright install chromium

Run on YOUR machine (do NOT run this in a cloud sandbox — Mr D's
CloudFront WAF blocks cloud IPs):
    python mrd_card_add.py --label "Zeko Card"
"""
from __future__ import annotations

import argparse
import getpass
import json
import sys
import time
from pathlib import Path
from typing import Optional

try:
    from playwright.sync_api import sync_playwright, Route, Request, Page
except ImportError:
    sys.stderr.write(
        "playwright is not installed. Install with:\n"
        "    pip install playwright\n"
        "    python -m playwright install chromium\n"
    )
    raise SystemExit(1)

from mrd_auth import MrDAuth
from mrd_browse import MrDClient
from mrd_common import OTPRequired, InvalidCredentials, MrDError
from mrd_session import SessionStore


CARDS_URL = "https://www.mrd.com/profile/cards?section=payment"
TOKEN_ENDPOINT = "/secure_fields_form_submit"
CALLBACK_HINTS = ("payu_result=", "/payu_redirect")


# -- auth ------------------------------------------------------------------


def get_auth(args) -> Optional[MrDAuth]:
    """Reuse the saved JWT if it's still live, else fresh login."""
    store = SessionStore()
    auth = store.load_auth()
    if auth is not None:
        remaining = store.seconds_remaining()
        print(f"[zeko] reusing saved session ({remaining}s left)")
        return auth

    email = args.email or input("email: ").strip()
    password = args.password or getpass.getpass("password: ")
    auth = MrDAuth(email=email, password=password)
    try:
        auth.login()
    except OTPRequired:
        otp = input("otp: ").strip()
        try:
            auth.login(otp=otp)
        except Exception as e:
            print(f"[zeko] login with OTP failed: {e}")
            return None
    except InvalidCredentials as e:
        print(f"[zeko] login failed: {e}")
        return None
    except MrDError as e:
        print(f"[zeko] login error: {e}")
        return None
    store.save(auth)
    print(f"[zeko] logged in as user_id={auth.user_id}")
    return auth


# -- browser-side interception --------------------------------------------


def _poll(cond, page: Page, timeout_s: int) -> bool:
    """Pump Playwright events while polling a predicate."""
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        if cond():
            return True
        try:
            page.wait_for_timeout(500)
        except Exception:
            # Page closed, context torn down, etc.
            return cond()
    return cond()


def intercept_token_submit(
    page: Page, context, timeout_s: int
) -> Optional[dict]:
    """
    Install a route that aborts the browser's POST to
    /secure_fields_form_submit and hands its body to us.
    Returns the captured JSON body, or None on timeout.
    """
    captured: dict = {}

    def on_route(route: Route, request: Request) -> None:
        url = request.url
        if request.method == "POST" and TOKEN_ENDPOINT in url:
            post = request.post_data
            try:
                body = json.loads(post) if post else {}
            except Exception:
                body = {"_raw": post}
            captured["body"] = body
            captured["url"] = url
            print(f"[zeko] intercepted POST {url}")
            try:
                route.abort("blockedbyclient")
            except Exception as e:
                # Still captured, just log the abort error
                print(f"[zeko] route.abort failed: {e}")
            return
        try:
            route.continue_()
        except Exception:
            # Browser may close mid-flight; swallow
            pass

    context.route("**/*", on_route)

    print(f"[zeko] opening {CARDS_URL}")
    print("[zeko] sign in if the browser asks, enter card, press Add card")
    print(f"[zeko] waiting up to {timeout_s}s for the token submit")

    try:
        page.goto(CARDS_URL, timeout=60_000)
    except Exception as e:
        print(f"[zeko] page.goto failed: {e}")

    ok = _poll(lambda: "body" in captured, page, timeout_s)
    if not ok:
        print(f"[zeko] timeout: no add-card submit captured in {timeout_s}s")
        return None
    return captured["body"]


def complete_3ds(page: Page, redirect_url: str, timeout_s: int) -> Optional[str]:
    """
    Navigate the same page to PayU's 3DS URL and wait for a callback URL
    (either api.mrdfood.com/payu_redirect/... or
     www.mrd.com/profile/cards?...payu_result=...).
    Returns the full callback URL, or None on timeout.
    """
    print(f"[zeko] opening 3DS: {redirect_url}")
    print("[zeko] complete 3DS verification in the browser window")

    callback: dict = {"url": None}

    def on_nav(frame):
        # Only top-level navigations carry the callback.
        if frame.parent_frame is not None:
            return
        u = frame.url or ""
        if any(h in u for h in CALLBACK_HINTS):
            callback["url"] = u

    page.on("framenavigated", on_nav)

    try:
        page.goto(redirect_url, timeout=60_000, wait_until="domcontentloaded")
    except Exception as e:
        # A redirect chain through PayU can trip strict wait_until options.
        # Not fatal — we're polling for the callback anyway.
        print(f"[zeko] (goto noted: {e})")

    ok = _poll(lambda: callback["url"] is not None, page, timeout_s)
    if not ok:
        print(f"[zeko] 3DS timed out at {page.url}")
        return None
    return callback["url"]


# -- orchestration --------------------------------------------------------


def run(args) -> int:
    auth = get_auth(args)
    if auth is None:
        return 2
    client = MrDClient.from_auth(auth)

    profile_dir = str(Path(args.profile).expanduser().absolute())
    Path(profile_dir).mkdir(parents=True, exist_ok=True)

    with sync_playwright() as p:
        context = p.chromium.launch_persistent_context(
            user_data_dir=profile_dir,
            headless=args.headless,
            viewport={"width": 420, "height": 820},
        )
        page = context.pages[0] if context.pages else context.new_page()

        body = intercept_token_submit(page, context, args.timeout)
        if body is None:
            context.close()
            return 3

        token_response = body.get("response")
        saved_card = body.get("saved_card") or {}
        verification = body.get("verification")

        if not token_response:
            print("[zeko] captured body missing 'response':")
            print(json.dumps(body, indent=2))
            context.close()
            return 4

        label = saved_card.get("label") or args.label
        is_default = bool(saved_card.get("is_default", args.default))

        print(
            f"[zeko] POST {TOKEN_ENDPOINT} from Python "
            f"(label={label!r}, default={is_default})"
        )
        try:
            result = client.submit_tokenized_card(
                token_response=token_response,
                label=label,
                is_default=is_default,
                verification=verification,
            )
        except Exception as e:
            print(f"[zeko] submit_tokenized_card failed: {e}")
            context.close()
            return 5

        print("[zeko] Mr D response:")
        print(json.dumps(result, indent=2, default=str))

        redirect_url = (result.get("verification") or {}).get("redirect_url")
        if not redirect_url:
            print("[zeko] no 3DS redirect — call saved_cards() to confirm")
            context.close()
            return 0

        callback_url = complete_3ds(page, redirect_url, args.timeout)
        context.close()

        if callback_url is None:
            return 6

        print(f"[zeko] PayU callback: {callback_url}")
        parsed = client.parse_payu_redirect(callback_url)
        print(json.dumps(parsed, indent=2))

        if parsed.get("succeeded"):
            print("[zeko] card saved.")
            try:
                cards = client.saved_cards()
                n = len(cards) if isinstance(cards, list) else "?"
                print(f"[zeko] saved_cards() returned {n} cards")
            except Exception as e:
                print(f"[zeko] saved_cards() check failed: {e}")
            return 0

        print("[zeko] card NOT saved.")
        return 7


# -- CLI ------------------------------------------------------------------


def main() -> int:
    ap = argparse.ArgumentParser(
        prog="mrd_card_add",
        description="Add a card to Mr D (browser tokenizes, Python submits).",
    )
    ap.add_argument("--email", help="Mr D email (prompt if omitted)")
    ap.add_argument("--password", help="Mr D password (prompt if omitted)")
    ap.add_argument(
        "--label", default="Zeko Card", help="card label if the form didn't set one"
    )
    ap.add_argument(
        "--default",
        action="store_true",
        default=True,
        help="mark as default card (default: true)",
    )
    ap.add_argument(
        "--profile",
        default="~/.mrd/browser",
        help="persistent Chromium profile dir (default: ~/.mrd/browser)",
    )
    ap.add_argument(
        "--headless",
        action="store_true",
        help="headless Chromium (default: show window so you can sign in and 3DS)",
    )
    ap.add_argument(
        "--timeout",
        type=int,
        default=600,
        help="seconds to wait for each step (default: 600)",
    )
    return run(ap.parse_args())


if __name__ == "__main__":
    sys.exit(main())
