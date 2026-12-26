"""
Mr D (mrdfood) account manager — browse/profile/cards module (v5).

Changes in this version:
  • Config + exceptions now come from mrd_common.
  • Auth-error detection lives in one place (_check_auth_error) used by both
    _get and _post. submit_tokenized_card no longer re-implements the check.
  • parse_payu_redirect returns separate `status` (PaymentsOS, capitalized)
    and `payu_result` (frontend, lowercase) fields, plus a normalized
    `succeeded` boolean so callers can branch cleanly without knowing which
    callback URL they parsed.
  • json imported at module top.
  • MrDClient.from_auth() reuses an MrDAuth's session for pooling + sticky
    loadbalancer cookie continuity.
  • token typed Optional[str] = None to match the anonymous use case.

Known public endpoints (verified live in the E2B sandbox):
  GET  api/landing-items/v7/                        public
  GET  api/landing-items/v5/banners/{large,deluxe,small}  public
  GET  api/v3/users/{id}/orders                     auth
  GET  api/v3/users/{id}/saved_cards                auth
  GET  ca-api/v1/users                              auth (profile)
  POST ca-api/restaurant/v2/secure_fields_form_submit  auth
  GET  www.mrd.com/api/seodata/settings/{keys/..}   public
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, List, Optional
from urllib.parse import parse_qs, urlparse

import requests

from mrd_common import (
    API_BASE, AUTH_BASE, WEB_BASE, CLIENT_HEADERS, AUTH_EXPIRED_CODES,
    AuthExpired,
)

BANNER_SECTIONS = {"large_banners", "deluxe_banner", "small_banners"}

# What payment methods the frontend declares its UI can show. The server
# filters this down to what's actually available on the order. Module-level
# because it never varies per client instance and never gets mutated.
# Captured 2026-12-26.
DEFAULT_PAYMENT_METHODS = [
    {"label": "Card",   "type": "credit",      "provider": "payu"},
    {"label": "Card",   "type": "credit",      "provider": "stitch"},
    {"label": "EFT",    "type": "instant_eft", "provider": "ipay"},
    {"label": "Cash",   "type": "cash",        "provider": "cash"},
    {"label": "Ebucks", "type": "ebucks",      "provider": "ebucks"},
]


@dataclass
class Address:
    lat: float
    lon: float
    street_number: str
    street_name: str
    suburb: str
    town: str
    postal_code: str
    vertical: str = "restaurant"
    # Extended fields captured 2026-12-26: needed for cart body and query strings
    province: str = ""           # e.g. "Gauteng"
    building_type: str = "house" # house / apartment / etc.
    label: str = "home"          # home / work / other
    location_id: Optional[int] = None  # Mr D's own place id (e.g. 210975076)

    # -- serializers ---------------------------------------------------------
    def as_query(self) -> dict:
        """Flat params for landing-items/* endpoints."""
        q = {
            "lat": self.lat, "lon": self.lon,
            "street_number": self.street_number,
            "street_name": self.street_name,
            "suburb": self.suburb, "town": self.town,
            "postal_code": self.postal_code,
            "vertical": self.vertical,
        }
        return q

    def as_cart_customer(self) -> dict:
        """Nested shape the cart endpoints want in `customer.address`."""
        return {
            "geo_location": {"lat": self.lat, "lon": self.lon},
            "street_number": self.street_number,
            "street_name": self.street_name,
            "suburb": self.suburb,
            "province": self.province,
            "postal_code": self.postal_code,
            "building_type": self.building_type,
            "label": self.label,
        }


@dataclass
class SavedAddress:
    """An entry in the user's saved_addresses array. Distinct from Address
    (which backs landing_items queries) because the field types differ:
    lat/lon are STRINGS here, keys are `latitude`/`longitude`, and there are
    extra optional fields (`complex`, `saved_delivery_instruction`).
    Captured 2026-12-26."""
    latitude: str
    longitude: str
    street_number: str
    street_name: str
    suburb: str
    town: str
    province: str
    postal_code: str
    building_type: str = "house"
    label: str = "home"
    complex: str = ""
    saved_delivery_instruction: str = ""
    location_id: Optional[int] = None  # server-assigned on add; present on delete

    # Magic label the server interprets as "remove the matching address".
    DELETE_MARKER = "_DELETE_ME_"

    def as_dict(self) -> dict:
        d = {
            "latitude": self.latitude,
            "longitude": self.longitude,
            "street_number": self.street_number,
            "street_name": self.street_name,
            "suburb": self.suburb,
            "town": self.town,
            "province": self.province,
            "postal_code": self.postal_code,
            "building_type": self.building_type,
            "complex": self.complex,
            "label": self.label,
            "saved_delivery_instruction": self.saved_delivery_instruction,
        }
        if self.location_id is not None:
            d["location_id"] = self.location_id
        return d

    def as_delete_payload(self) -> dict:
        """Same address data, label swapped for the delete marker."""
        d = self.as_dict()
        d["label"] = self.DELETE_MARKER
        return d


@dataclass
class CartItem:
    """One line that goes into cart POSTs. The 4-level ID chain is
    item_id € section_id € menu_id € restaurant_id in URL params."""
    section_id: int
    item_id: int
    variant_id: int
    quantity: int = 1
    options: List[dict] = field(default_factory=list)   # [{id, items:[{id}, ...]}]
    extras: List[dict] = field(default_factory=list)
    addons: List[dict] = field(default_factory=list)

    def as_quote(self) -> dict:
        return {
            "section_id": self.section_id,
            "item_id": self.item_id,
            "variant_id": self.variant_id,
            "quantity": self.quantity,
            "options": self.options,
            "extras": self.extras,
            "addons": self.addons,
        }

    def as_add(self, restaurant_id: int, menu_id: int) -> dict:
        """Shape the POST /cart/{id}/items endpoint wants (flat, with IDs)."""
        d = self.as_quote()
        d["restaurant_id"] = restaurant_id
        d["menu_id"] = menu_id
        return d


@dataclass
class Offer:
    kind: str                     # large_banner / deluxe_banner / small_banner
    name: str                     # analytics_id — Mr D's own campaign name
    description: str              # display.additional_data (promo copy + code)
    restaurant_ids: List[int]     # participating stores
    image: Optional[str]          # display.main_image.filename
    uuid: str


@dataclass
class MrDClient:
    """
    Public reads work without a token (pass token=None). user_id is only
    required for per-user endpoints (/orders, /saved_cards).
    """
    token: Optional[str] = None
    user_id: Optional[int] = None
    device_id: str = ""
    session: requests.Session = field(default_factory=requests.Session)

    # -- constructors ---------------------------------------------------------
    @classmethod
    def from_auth(cls, auth) -> "MrDClient":
        """Reuse an authenticated MrDAuth's session, token, and user_id."""
        return cls(
            token=auth.token,
            user_id=auth.user_id,
            device_id=auth.device_id,
            session=auth.session,
        )

    # -- internals ------------------------------------------------------------
    def _headers(self, with_auth: bool = True,
                 extra: Optional[dict] = None) -> dict:
        h = {**CLIENT_HEADERS, "x-device-id": self.device_id}
        if with_auth and self.token:
            h["authorization"] = f"Bearer {self.token}"
        if extra:
            h.update(extra)
        return h

    @staticmethod
    def _check_auth_error(r: requests.Response) -> None:
        """If the response looks like an auth failure Mr D's API cares about,
        raise AuthExpired. Otherwise return quietly; caller must still call
        raise_for_status()."""
        if r.status_code not in (401, 403):
            return
        try:
            code = (r.json().get("error") or {}).get("error_code")
        except Exception:
            return
        if code in AUTH_EXPIRED_CODES:
            raise AuthExpired(f"{code}: bearer missing or expired")

    def _get(self, url: str, params: Optional[dict] = None,
             with_auth: bool = True,
             extra_headers: Optional[dict] = None) -> Any:
        r = self.session.get(url, headers=self._headers(with_auth, extra_headers),
                             params=params, timeout=20)
        if with_auth:
            self._check_auth_error(r)
        r.raise_for_status()
        return r.json()

    def _post(self, url: str, body: dict, with_auth: bool = True,
              params: Optional[dict] = None,
              extra_headers: Optional[dict] = None) -> Any:
        hdrs = {"content-type": "application/json"}
        if extra_headers:
            hdrs.update(extra_headers)
        r = self.session.post(
            url,
            headers=self._headers(with_auth, hdrs),
            params=params,
            data=json.dumps(body),
            timeout=20,
        )
        if with_auth:
            self._check_auth_error(r)
        r.raise_for_status()
        return r.json()

    def _put(self, url: str, body: dict, with_auth: bool = True,
             extra_headers: Optional[dict] = None) -> Any:
        """Same shape as _post, but PUT. Also returns a stable dict on a
        2xx-with-empty-body response so callers don't have to branch."""
        hdrs = {"content-type": "application/json"}
        if extra_headers:
            hdrs.update(extra_headers)
        r = self.session.put(
            url,
            headers=self._headers(with_auth, hdrs),
            data=json.dumps(body),
            timeout=20,
        )
        if with_auth:
            self._check_auth_error(r)
        r.raise_for_status()
        if not r.content:
            return {"ok": True, "status_code": r.status_code}
        try:
            return r.json()
        except ValueError:
            return {"ok": True, "status_code": r.status_code,
                    "text": r.text}

    # -- browse / offers (no auth) -------------------------------------------
    def landing_items(self, addr: Address) -> Any:
        """The home feed: a layout index of section pointers.
        2026-12-26 capture shows this now sends x-user-id when auth'd."""
        extra = None
        if self.user_id:
            extra = {"x-user-id": str(self.user_id)}
        return self._get(
            f"{API_BASE}/landing-items/v7/",
            params=addr.as_query(),
            with_auth=bool(self.token),
            extra_headers=extra,
        )

    # -- restaurants (auth) ---------------------------------------------------
    def restaurant_semi_static(self, addr: Address) -> Any:
        """Restaurant cards keyed to this address — slow-moving fields
        (name, cuisine tags, hours, delivery zones). Captured 2026-12-26."""
        extra = {"x-user-id": str(self.user_id)} if self.user_id else None
        params = addr.as_query()
        if self.user_id:
            params["user_id"] = self.user_id
        return self._get(
            f"{API_BASE}/landing-items/v3/restaurants/semi_static",
            params=params, extra_headers=extra,
        )

    def restaurant_dynamic(self, addr: Address) -> Any:
        """Restaurant cards' fast-moving fields — current collect/deliver wait
        times, open/closed state, promos. Feed these into create_cart's
        collect_time_mins / deliver_time_mins. Captured 2026-12-26."""
        extra = {"x-user-id": str(self.user_id)} if self.user_id else None
        params = addr.as_query()
        if self.user_id:
            params["user_id"] = self.user_id
        return self._get(
            f"{API_BASE}/landing-items/v3/restaurants/dynamic",
            params=params, extra_headers=extra,
        )

    def menu(self, menu_id: int, flattened: bool = True) -> Any:
        """The full menu for a restaurant, by menu_id (from landing-items or
        from a restaurant's SvelteKit __data.json). Captured 2026-12-26."""
        return self._get(
            f"{API_BASE}/v2/menus/{menu_id}",
            params={"flattened": "true"} if flattened else None,
        )

    # -- cart (auth) ----------------------------------------------------------
    def cart_quote(
        self, restaurant_id: int, menu_id: int,
        items: List[CartItem], address: Address,
    ) -> Any:
        """Price-check a potential cart without creating one. Captured 2026-12-26.
        Useful for "what will this cost?" before the user commits."""
        body = {
            "restaurant": {"id": restaurant_id},
            "menu_id": menu_id,
            "items": [i.as_quote() for i in items],
            "customer": {"address": address.as_cart_customer()},
        }
        return self._post(
            f"{AUTH_BASE}/restaurant/v4/cart",
            body,
            params={"quote": "true"},
        )

    def create_cart(
        self, restaurant_id: int, menu_id: int, address: Address,
        collect_time_mins: int, deliver_time_mins: int,
        cart_type: str = "RestaurantCart",
    ) -> Any:
        """Open a new cart for this restaurant. Returns the cart object with its
        UUID (used in subsequent /items calls). Captured 2026-12-26.

        collect_time_mins / deliver_time_mins come from restaurant_dynamic()."""
        body = {
            "cart_type": cart_type,
            "menu_id": menu_id,
            "restaurant": {"id": restaurant_id},
            "customer": {"address": address.as_cart_customer()},
            "collect_time_mins": collect_time_mins,
            "deliver_time_mins": deliver_time_mins,
        }
        return self._post(f"{AUTH_BASE}/restaurant/v4/cart", body)

    def add_cart_item(
        self, cart_id: str, restaurant_id: int, menu_id: int,
        item: CartItem,
    ) -> Any:
        """Add one line to an existing cart. Captured 2026-12-26."""
        return self._post(
            f"{AUTH_BASE}/restaurant/v4/cart/{cart_id}/items",
            item.as_add(restaurant_id=restaurant_id, menu_id=menu_id),
        )

    def remove_cart_item(self, cart_id: str, index: int) -> dict:
        """Remove one line from an existing cart.
        Captured 2026-12-26 (HAR): DELETE /cart/{id}/items/{index}, no body,
        returns 200 with empty response. Items are addressed by their
        INTEGER POSITION in the cart's items array — after a remove the
        indices of trailing items shift down by one."""
        if not isinstance(index, int) or index < 0:
            # Fail here rather than paper the index into a URL and get a
            # cryptic 404 back. Negative values would otherwise hit the
            # server as `/items/-1` and look like a routing bug.
            raise ValueError(f"cart item index must be a non-negative int, got {index!r}")
        url = f"{AUTH_BASE}/restaurant/v4/cart/{cart_id}/items/{index}"
        r = self.session.delete(url, headers=self._headers(True), timeout=20)
        self._check_auth_error(r)
        r.raise_for_status()
        return {"ok": True, "status_code": r.status_code}

    def cart(self) -> Any:
        """Current cart contents + totals.
        Captured 2026-12-25: GET ca-api/restaurant/v4/cart.
        Returns the one open cart for this user (Mr D allows one at a time).
        Response shape needs a non-empty-cart capture to pin down."""
        return self._get(f"{AUTH_BASE}/restaurant/v4/cart")

    # -- checkout / order (auth) ---------------------------------------------
    def checkout_cart(self, cart_id: str) -> Any:
        """Convert a cart into an order. Returns the order (incl. its id).
        Captured 2026-12-26 — body is literally `{}`."""
        return self._post(
            f"{AUTH_BASE}/restaurant/v4/cart/{cart_id}/checkout",
            {},
        )

    def order(self, order_id: int) -> Any:
        """Fetch a specific order by id (post-checkout detail).
        Captured 2026-12-26."""
        if not self.user_id:
            raise RuntimeError("user_id required for /orders/{id}")
        return self._get(
            f"{API_BASE}/v3/users/{self.user_id}/orders/{order_id}",
        )

    # Kept as a class-level alias so existing callers using
    # `client.DEFAULT_PAYMENT_METHODS` keep working; the canonical definition
    # lives at module level now.
    DEFAULT_PAYMENT_METHODS = DEFAULT_PAYMENT_METHODS

    def payment_methods(self, order_id: int,
                        supported: Optional[List[dict]] = None) -> Any:
        """Ask what payment methods are enabled on this order. The body
        tells the server which methods WE (the client) support; it filters
        to what's actually offered on the order. Captured 2026-12-26."""
        return self._post(
            f"{AUTH_BASE}/restaurant/v4/orders/{order_id}/payment_methods",
            {"supported": supported or DEFAULT_PAYMENT_METHODS},
        )

    def wallet_refunds(self, limit: int = 1, offset: int = 0) -> Any:
        """Wallet refund credit. Captured 2026-12-26."""
        if not self.user_id:
            raise RuntimeError("user_id required for /wallet")
        return self._get(
            f"{API_BASE}/v3/users/{self.user_id}/wallet/refunds",
            params={"limit": limit, "offset": offset},
        )

    def tal_voucher_config(self) -> Any:
        """Frontend-side Takealot voucher config. Captured 2026-12-26."""
        return self._get(f"{WEB_BASE}/api/config/tal-voucher", with_auth=False)

    # -- addresses (auth) ----------------------------------------------------
    # Captured 2026-12-26: Mr D does NOT have /addresses endpoints. The user's
    # saved_addresses live on the user record itself. Changes go through a
    # single PUT /v1/users/{id} that's effectively an UPSERT on the array.
    # Deletion uses a magic label "_DELETE_ME_".
    def _put_user(self, body: dict) -> Any:
        """Internal: PUT /v1/users/{user_id} with a partial body.
        Returns whatever _put returns — parsed JSON or a status-dict
        when the body is empty."""
        if not self.user_id:
            raise RuntimeError("user_id required to update user record")
        return self._put(f"{AUTH_BASE}/v1/users/{self.user_id}", body)

    def addresses(self) -> List[dict]:
        """List the user's saved addresses from the profile.
        Shape: list of dicts (same shape as SavedAddress.as_dict()).
        Returns [] if the profile carries no addresses or the key sits at
        an unexpected nest; never raises on a malformed-but-non-None
        profile."""
        p = self.profile() or {}
        # Walk the known nests. `(p.get("user") or {})` handles the case
        # where "user" is present but literally None — a bare
        # `p.get("user", {}).get(...)` would blow up on that.
        for parent in (p, p.get("user") or {}, (p.get("data") or {})):
            if not isinstance(parent, dict):
                continue
            addrs = parent.get("saved_addresses")
            if isinstance(addrs, list):
                return addrs
        return []

    def add_address(self, address: SavedAddress) -> Any:
        """Create a new saved address. PUT with a single entry adds it;
        existing entries are left alone."""
        return self._put_user({"saved_addresses": [address.as_dict()]})

    def update_address(self, address: SavedAddress) -> Any:
        """Modify an existing saved address. Same PUT shape as add — the
        server matches by the address's identifying fields and updates
        label/instructions/etc."""
        return self._put_user({"saved_addresses": [address.as_dict()]})

    def delete_address(self, address: SavedAddress) -> Any:
        """Remove a saved address. Sends the address's own data with its
        label replaced by SavedAddress.DELETE_MARKER ('_DELETE_ME_')."""
        return self._put_user(
            {"saved_addresses": [address.as_delete_payload()]}
        )

    # -- URL helpers ----------------------------------------------------------
    @staticmethod
    def parse_fooditem(fooditem: str) -> dict:
        """Mr D encodes a menu item's full path as `item_id € section_id €
        menu_id € restaurant_id` (literal € = \\u20ac). Captured 2026-12-26."""
        parts = fooditem.split("\u20ac")
        if len(parts) != 4:
            raise ValueError(f"bad fooditem (want 4 €-parts): {fooditem!r}")
        return {
            "item_id": int(parts[0]),
            "section_id": int(parts[1]),
            "menu_id": int(parts[2]),
            "restaurant_id": int(parts[3]),
        }

    def find_offers(self, addr: Address) -> List[Offer]:
        """Walk the layout, follow banner section endpoints, return Offer records."""
        feed = self.landing_items(addr) or {}
        offers: List[Offer] = []
        # `or []` handles both "key missing" and "key present but None":
        # Mr D has historically sent `layout: null` when the feed is empty
        # for this address, which would crash a bare .get("layout", []).
        for section in (feed.get("layout") or []):
            if not isinstance(section, dict):
                continue
            if section.get("type") not in BANNER_SECTIONS:
                continue
            ep = section.get("endpoint")
            if not ep:
                continue
            try:
                body = self._get(f"{API_BASE}{ep}", with_auth=False)
            except requests.HTTPError:
                continue
            for items in body.values():
                if not isinstance(items, list):
                    continue
                for b in items:
                    disp = b.get("display") or {}
                    offers.append(Offer(
                        kind=b.get("type", ""),
                        name=b.get("analytics_id") or disp.get("title") or "",
                        description=(disp.get("additional_data") or "").strip(),
                        restaurant_ids=b.get("ids", []) or [],
                        image=(disp.get("main_image") or {}).get("filename"),
                        uuid=b.get("_uuid", ""),
                    ))
        # de-dupe by uuid
        seen, out = set(), []
        for o in offers:
            if o.uuid and o.uuid not in seen:
                seen.add(o.uuid)
                out.append(o)
        return out

    # -- user-scoped reads (auth) --------------------------------------------
    def profile(self) -> Any:
        """Who-am-I. On ca-api.mrdfood.com."""
        return self._get(f"{AUTH_BASE}/v1/users")

    def orders(self, offset: int = 0, limit: int = 10) -> Any:
        if not self.user_id:
            raise RuntimeError("user_id required for /orders")
        return self._get(
            f"{API_BASE}/v3/users/{self.user_id}/orders",
            params={"offset": offset, "limit": limit},
        )

    def saved_cards(self, providers: Optional[List[str]] = None) -> Any:
        if not self.user_id:
            raise RuntimeError("user_id required for /saved_cards")
        return self._get(
            f"{API_BASE}/v3/users/{self.user_id}/saved_cards",
            params={"client_provider": providers or ["stitch", "payu"]},
        )

    def voucher_credit(self, limit: int = 1, offset: int = 0) -> Any:
        """Wallet voucher/credit balance.
        Captured 2026-12-25: GET api/v3/users/{id}/wallet/voucher_credit"""
        if not self.user_id:
            raise RuntimeError("user_id required for /wallet")
        return self._get(
            f"{API_BASE}/v3/users/{self.user_id}/wallet/voucher_credit",
            params={"limit": limit, "offset": offset},
        )

    def promotional_text(self, verticals: Optional[List[str]] = None) -> Any:
        """Vertical-scoped promo banner strings.
        Captured 2026-12-25: POST api/search/promotional_text {verticals:[...]}"""
        return self._post(
            f"{API_BASE}/search/promotional_text",
            {"verticals": verticals or ["restaurant"]},
        )

    # -- cards: submit a client-side-tokenized card (auth) --------------------
    def submit_tokenized_card(
        self,
        token_response: dict,
        label: str,
        is_default: bool = True,
        verification: Optional[dict] = None,
    ) -> dict:
        """
        POST to the secure_fields_form_submit endpoint. This endpoint is
        DUAL-PURPOSE (confirmed 2026-12-26):

          1. **Save a card** — pass `verification={}` (or omit). The server
             tokenizes and stores the card against the user.

          2. **Pay for an order** — pass `verification={"client_callback_url":
             "https://www.mrd.com/restaurant/order/{order_id}/checkout"
             "?section=payment&payu_result="}`. The server charges the card
             for the order; PayU 3DS fires; callback lands on the URL you gave.
             On a saved-card charge the frontend RE-tokenizes before POSTing.

        The `token_response` is the dict PayU/Evervault's client-side JS
        hands back after the user types their card into the browser form —
        this method does NOT tokenize raw PAN/CVV. See mrd_card_add.py's
        Playwright wrapper for how to produce `token_response`.
        """
        body = {
            "response": token_response,
            "saved_card": {"is_default": is_default, "label": label},
            "verification": verification or {},
        }
        return self._post(
            f"{AUTH_BASE}/restaurant/v2/secure_fields_form_submit",
            body,
        )

    def pay_order(
        self,
        order_id: int,
        token_response: dict,
        label: str = "",
        is_default: bool = False,
    ) -> dict:
        """
        Thin convenience wrapper for the pay-for-order use of
        secure_fields_form_submit. Builds the client_callback_url from the
        order_id (confirmed shape 2026-12-26: order 354319550's callback was
        'https://www.mrd.com/restaurant/order/354319550/checkout?section=
         payment&payu_result='). The response's verification.redirect_url is
        the PayU 3DS URL; the eventual callback is parsed with
        parse_payu_redirect().
        """
        return self.submit_tokenized_card(
            token_response=token_response,
            label=label or f"Card for order {order_id}",
            is_default=is_default,
            verification={
                "client_callback_url": (
                    f"{WEB_BASE}/restaurant/order/{order_id}/checkout"
                    f"?section=payment&payu_result="
                )
            },
        )

    # -- parse PayU's two different redirect shapes --------------------------
    @staticmethod
    def parse_payu_redirect(url: str) -> dict:
        """
        Pull identifiers out of a PayU redirect URL. Two shapes:
          1) api.mrdfood.com/payu_redirect/?...&status=Succeeded|Failed|...
             PaymentsOS canonical statuses (capitalized).
          2) www.mrd.com/profile/cards?section=payment&payu_result=success|failure
             The frontend simplification (lowercase).
        Returns both keys separately, plus a normalized `succeeded` bool so
        callers can branch without knowing which URL they got.
        """
        q = parse_qs(urlparse(url).query)
        flat = {k: v[0] for k, v in q.items() if v}

        status = flat.get("status")                # PaymentsOS
        payu_result = flat.get("payu_result")      # frontend

        # Normalized outcome — True only if BOTH are present-and-good or one is
        # the known success value. Anything else (Failed, failure, None) → False.
        if status is not None:
            # PayU/PaymentsOS uses both "Succeed" (seen live 2026-12-14) and
            # "Succeeded" (canonical). Treat both as success; anything else
            # is a failure. Caught by a real capture after v5 shipped —
            # the old code silently reported false negatives on real card saves.
            succeeded = status.lower() in ("succeed", "succeeded")
        elif payu_result is not None:
            succeeded = payu_result.lower() == "success"
        else:
            succeeded = None  # URL didn't carry an outcome

        return {
            "payment_id": flat.get("payment_id"),
            "authorization_id": flat.get("authorization_id"),
            "status": status,
            "payu_result": payu_result,
            "succeeded": succeeded,
            "success_url": flat.get("success_url"),
            "fail_url": flat.get("fail_url"),
        }

    # -- public SEO strings (no auth) ----------------------------------------
    def seo_strings(self, *keys: str) -> dict:
        """
        Look up localized UI strings. Keys are slash-joined into the path.
        Returns {key: value}. Lives on www.mrd.com, no auth required.
        """
        if not keys:
            return {}
        path = "/".join(keys)
        r = self.session.get(
            f"{WEB_BASE}/api/seodata/settings/{path}",
            headers={"accept": "application/json",
                     "user-agent": CLIENT_HEADERS["x-platform-version"]},
            timeout=20,
        )
        r.raise_for_status()
        rows = r.json() or []
        return {row.get("key"): row.get("value") for row in rows if row.get("key")}


# ---- demo -------------------------------------------------------------------
if __name__ == "__main__":
    client = MrDClient(device_id="deadbeefdeadbeefdeadbeefdeadbeef")
    home = Address(lat=-33.9789822, lon=18.5455264,
                   street_number="118B", street_name="Pluto Road",
                   suburb="Surrey Estate", town="Cape Town",
                   postal_code="7764")
    for offer in client.find_offers(home):
        print(f"• {offer.name}")
        if offer.description:
            print(f"    {offer.description[:120]}")
        print(f"    → {len(offer.restaurant_ids)} restaurants")
