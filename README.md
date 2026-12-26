# Mr D (mrdfood) Python client

Python modules that wrap the Mr D Food (mrd.com) account API, reverse-engineered
from devtools captures and verified live against prod. For personal use on your
own account.

## Modules

| file | purpose |
|---|---|
| `mrd_common.py` | Shared constants (API bases, headers, API key), exception hierarchy |
| `mrd_auth.py` | Login + OTP + JWT handling |
| `mrd_browse.py` | Browse feed, offers, profile, orders, saved cards, card-save submit |
| `mrd_session.py` | On-disk session persistence so repeated runs don't burn fresh OTPs |
| `mrd_card_add.py` | CLI: browser tokenizes the card, Python submits it (Playwright) |

## Install

Python 3.9+ and `requests`. Drop the files next to each other (or install as a package).

```bash
pip install requests
# Only if you'll use mrd_card_add.py:
pip install playwright
python -m playwright install chromium
```

## Quick start

```python
from mrd_auth import MrDAuth, OTPRequired, InvalidCredentials
from mrd_browse import MrDClient, Address
from mrd_session import SessionStore

store = SessionStore()                      # ~/.mrd/session.json by default
auth = store.load_auth()                    # None if missing/expired

if auth is None:
    auth = MrDAuth(email="you@example.com", password=input("password: "))
    try:
        auth.login()
    except OTPRequired as e:
        print(e)                            # e.g. "VERIFICATION_REQUIRED: OTP sent to ******1266"
        auth.login(otp=input("SMS code: "))
    except InvalidCredentials as e:
        raise SystemExit(f"login failed: {e}")
    store.save(auth)                        # token persists for its 30 min lifetime

client = MrDClient.from_auth(auth)          # reuses session + headers
print(client.profile())
print(client.orders(limit=5))
print(client.saved_cards())
```

Subsequent runs within the 30-minute token window skip login entirely.
`store.seconds_remaining()` tells you how long the saved token has left.

## Public endpoints (no auth required)

```python
anon = MrDClient(device_id="any-32-char-hex")
addr = Address(lat=-33.98, lon=18.55, street_number="118B",
               street_name="Pluto Road", suburb="Surrey Estate",
               town="Cape Town", postal_code="7764")
for offer in anon.find_offers(addr):
    print(f"• {offer.name}  ({len(offer.restaurant_ids)} restaurants)")
```

## Card save flow

1. User enters PAN/CVV in the Mr D add-card form in a real browser
2. Evervault + PayU JS tokenize client-side (Python can't do this part)
3. Hand the resulting `token_response` dict to `client.submit_tokenized_card(...)`
4. Follow `verification.redirect_url` for 3DS
5. Parse the callback with `MrDClient.parse_payu_redirect(url)` — `succeeded` is
   the normalized bool (handles both `Succeed`/`Succeeded` from PaymentsOS and
   `success`/`failure` from the frontend)

### `mrd_card_add.py` — the one-shot CLI

Does steps 1–5 above end-to-end. Chromium runs the Evervault/PayU SDK (it HAS
to live in a browser); `/secure_fields_form_submit` is POSTed from **Python**,
not from Chromium. The browser's own POST is intercepted and aborted.

```bash
python mrd_card_add.py --label "Zeko Card"
```

Flags:

- `--email`, `--password` — supply up front or get prompted
- `--label` — card label if the form didn't set one (default: `Zeko Card`)
- `--profile` — persistent Chromium profile dir (default: `~/.mrd/browser`)
- `--headless` — run Chromium headless (default: windowed; you need to see the
  form, sign in once, and complete 3DS)
- `--timeout` — seconds to wait for each step (default: 600)

First run: the Chromium window opens on the Mr D cards page. You sign in,
enter card details, click **Add card**. The script intercepts the outgoing
token POST, aborts it, and hands the body to Python. Python POSTs it to Mr D;
the response carries a 3DS redirect URL; the same Chromium window is sent
there for you to complete 3DS. The PayU callback URL is parsed and reported.

Subsequent runs: Chromium reuses the saved profile cookies — no re-sign-in.

**Run this on your own machine, not a cloud VM.** `api.mrdfood.com` blocks
cloud IPs at the CloudFront edge; a residential ZA connection works end-to-end.

## Operational notes

- **Token lifetime: 30 minutes** (verified via `iat`/`exp`). `SessionStore` has a
  30-second safety buffer before considering a token expired.
- **OTP SMS**: on this account only `SIGN_IN BASIC` + SMS is enabled. Fresh login
  always requires a fresh code.
- **CloudFront WAF**: `api.mrdfood.com` sits behind CloudFront with WAF that blocks
  cloud/datacenter IPs even with a valid bearer. `ca-api.mrdfood.com` does not.
  Running from a real device on a residential ZA connection works end-to-end;
  running from a cloud VM may return 403 `INVALID_CONSUMER_CLIENT` from
  CloudFront, not from Mr D's origin. For headless automation on a server,
  you'll need a residential proxy.
- **Error taxonomy** (all in `mrd_common`):
  - `OTPRequired` — SMS code needed; call `login(otp=...)` again
  - `InvalidCredentials` — wrong email/password OR wrong OTP; user must act
  - `AuthExpired` — bearer missing/expired; call `store.clear()` and re-login
  - `MrDError` is the base of all of the above

## Session file format

`~/.mrd/session.json`, mode `0600`, atomic write via `.tmp` + rename.

```json
{
  "token":     "<JWT>",
  "user_id":   14450881,
  "device_id": "<32-char hex>",
  "exp":       1797208667,
  "saved_at":  1797206900
}
```

Password is **never** written. The on-disk fields are what the server has
already issued.

## Running the tests

```bash
pip install pytest responses pytest-timeout
pytest tests/
```

Set `MRD_LIVE=1` to also run tests that hit the live anonymous Mr D endpoints
(no credentials needed; they only exercise public paths like the landing feed
and SEO strings).
