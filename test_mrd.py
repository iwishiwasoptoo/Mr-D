"""
Unit tests for the Mr D account manager — the pure functions and the
dataclass serializers. Everything here runs offline: no network, no
browser, no live tokens.

Run:
    pip install pytest
    pytest test_mrd.py -v

What this covers:
  mrd_common   — safe_error_summary
  mrd_auth     — _decode_user_id, _extract_token
  mrd_session  — _jwt_exp, SessionStore (atomic write, expiry, clear)
  mrd_browse   — Address / SavedAddress / CartItem serializers,
                 MrDClient.parse_payu_redirect, MrDClient.parse_fooditem,
                 MrDClient.addresses() extraction + find_offers() guards

Any method that hits the network is left for integration tests on the
user's own machine — those captures live outside the repo.
"""
from __future__ import annotations

import base64
import json
import os
import stat
import time
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from mrd_common import (
    safe_error_summary, AUTH_EXPIRED_CODES, OTP_REQUIRED_CODES,
    MrDError, InvalidCredentials, OTPRequired, AuthExpired,
)
from mrd_auth import _decode_user_id, _extract_token
from mrd_session import SessionStore, SessionError, _jwt_exp
from mrd_browse import (
    Address, SavedAddress, CartItem, MrDClient,
    DEFAULT_PAYMENT_METHODS,
)


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _make_jwt(claims: dict) -> str:
    """Build a syntactically valid but unsigned JWT (for parsing tests only)."""
    def _b64(d: dict) -> str:
        raw = json.dumps(d, separators=(",", ":")).encode()
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
    header = _b64({"alg": "none", "typ": "JWT"})
    payload = _b64(claims)
    sig = _b64({"sig": "fake"})
    return f"{header}.{payload}.{sig}"


# ---------------------------------------------------------------------------
# mrd_common
# ---------------------------------------------------------------------------

class TestSafeErrorSummary:
    def test_full_error(self):
        r = MagicMock()
        r.json.return_value = {
            "error": {"error_code": "INVALID_TOKEN",
                      "friendly_message": "Please sign in again"}
        }
        r.status_code = 401
        assert safe_error_summary(r) == "INVALID_TOKEN: Please sign in again"

    def test_code_only(self):
        r = MagicMock()
        r.json.return_value = {"error": {"error_code": "RATE_LIMITED"}}
        r.status_code = 429
        assert safe_error_summary(r) == "RATE_LIMITED"

    def test_message_only(self):
        r = MagicMock()
        r.json.return_value = {"error": {"friendly_message": "oops"}}
        r.status_code = 500
        assert safe_error_summary(r) == "UNKNOWN: oops"

    def test_unparseable(self):
        r = MagicMock()
        r.json.side_effect = ValueError("not json")
        r.status_code = 503
        assert safe_error_summary(r) == "HTTP 503"

    def test_no_error_key(self):
        # When the body parses but has no `error` field, the current impl
        # returns "UNKNOWN" (the error_code default) rather than falling
        # through to the HTTP {status} branch. Pinning this so a future
        # refactor notices.
        r = MagicMock()
        r.json.return_value = {"something": "else"}
        r.status_code = 418
        assert safe_error_summary(r) == "UNKNOWN"

    def test_known_code_sets(self):
        assert "INVALID_TOKEN" in AUTH_EXPIRED_CODES
        assert "OTP_REQUIRED" in OTP_REQUIRED_CODES

    def test_exception_hierarchy(self):
        # Make sure catching MrDError catches the lot — login code depends on this.
        assert issubclass(InvalidCredentials, MrDError)
        assert issubclass(OTPRequired, MrDError)
        assert issubclass(AuthExpired, MrDError)


# ---------------------------------------------------------------------------
# mrd_auth
# ---------------------------------------------------------------------------

class TestDecodeUserId:
    def test_valid_sub(self):
        jwt = _make_jwt({"sub": "14450881", "exp": 9999999999})
        assert _decode_user_id(jwt) == 14450881

    def test_non_numeric_sub(self):
        jwt = _make_jwt({"sub": "not-an-int"})
        assert _decode_user_id(jwt) is None

    def test_missing_sub(self):
        jwt = _make_jwt({"exp": 9999999999})
        assert _decode_user_id(jwt) is None

    def test_garbage_input(self):
        assert _decode_user_id("not.a.jwt") is None
        assert _decode_user_id("only_one_part") is None
        assert _decode_user_id("") is None


class TestExtractToken:
    def test_top_level_token(self):
        assert _extract_token({"token": "abc"}) == "abc"

    def test_access_token(self):
        assert _extract_token({"access_token": "xyz"}) == "xyz"

    def test_nested_data(self):
        assert _extract_token({"data": {"token": "nested"}}) == "nested"

    def test_nested_result(self):
        assert _extract_token({"result": {"token": "r"}}) == "r"

    def test_nested_session(self):
        assert _extract_token({"session": {"token": "s"}}) == "s"

    def test_priority_top_wins(self):
        # If both top-level and nested are present, top-level wins.
        assert _extract_token({"token": "top", "data": {"token": "nested"}}) == "top"

    def test_none_when_absent(self):
        assert _extract_token({"user_id": 1}) is None
        assert _extract_token({}) is None


# ---------------------------------------------------------------------------
# mrd_session
# ---------------------------------------------------------------------------

class TestJwtExp:
    def test_valid_exp(self):
        jwt = _make_jwt({"exp": 1797208667, "sub": "1"})
        assert _jwt_exp(jwt) == 1797208667

    def test_missing_exp(self):
        assert _jwt_exp(_make_jwt({"sub": "1"})) is None

    def test_garbage(self):
        assert _jwt_exp("not.a.jwt") is None


class TestSessionStore:
    def _store(self, tmp_path: Path) -> SessionStore:
        return SessionStore(path=tmp_path / "session.json")

    def _auth(self, exp_in: int = 1800):
        """A MagicMock stand-in for MrDAuth with the fields save() reads."""
        a = MagicMock()
        a.token = _make_jwt({"sub": "99", "exp": int(time.time()) + exp_in})
        a.user_id = 99
        a.device_id = "deadbeefdeadbeefdeadbeefdeadbeef"
        return a

    def test_save_and_load(self, tmp_path):
        store = self._store(tmp_path)
        store.save(self._auth())
        auth = store.load_auth()
        assert auth is not None
        assert auth.user_id == 99
        assert auth.device_id == "deadbeefdeadbeefdeadbeefdeadbeef"
        assert auth.password == ""  # never persisted, always empty on reload

    def test_file_is_0600(self, tmp_path):
        store = self._store(tmp_path)
        store.save(self._auth())
        mode = stat.S_IMODE(os.stat(store.path).st_mode)
        assert mode == 0o600, f"token file mode was {mode:#o}, want 0o600"

    def test_refuse_unauth_save(self, tmp_path):
        store = self._store(tmp_path)
        bad = MagicMock()
        bad.token = None
        bad.user_id = 99
        with pytest.raises(SessionError):
            store.save(bad)

    def test_refuse_token_without_exp(self, tmp_path):
        store = self._store(tmp_path)
        bad = MagicMock()
        bad.token = _make_jwt({"sub": "99"})  # no exp
        bad.user_id = 99
        bad.device_id = "x" * 32
        with pytest.raises(SessionError):
            store.save(bad)

    def test_expired_token_returns_none(self, tmp_path):
        store = self._store(tmp_path)
        store.save(self._auth(exp_in=-60))  # expired 60s ago
        assert store.load_auth() is None

    def test_safety_buffer_rejects_just_expiring(self, tmp_path):
        # Default buffer is 30s; a token expiring in 10s should not load.
        store = self._store(tmp_path)
        store.save(self._auth(exp_in=10))
        assert store.load_auth() is None

    def test_clear(self, tmp_path):
        store = self._store(tmp_path)
        store.save(self._auth())
        assert store.path.exists()
        store.clear()
        assert not store.path.exists()
        # Idempotent.
        store.clear()

    def test_missing_file_returns_none(self, tmp_path):
        store = self._store(tmp_path)
        assert store.load_auth() is None
        assert store.load_raw() is None
        assert store.seconds_remaining() is None

    def test_seconds_remaining(self, tmp_path):
        store = self._store(tmp_path)
        store.save(self._auth(exp_in=1800))
        remaining = store.seconds_remaining()
        assert remaining is not None
        assert 1700 <= remaining <= 1800

    def test_corrupt_file_raises(self, tmp_path):
        store = self._store(tmp_path)
        store.path.parent.mkdir(parents=True, exist_ok=True)
        store.path.write_text("this is not json {")
        with pytest.raises(SessionError):
            store.load_raw()

    def test_write_is_atomic_leaves_no_tmp(self, tmp_path):
        store = self._store(tmp_path)
        store.save(self._auth())
        tmp = store.path.with_suffix(store.path.suffix + ".tmp")
        assert not tmp.exists(), "tmp file should be renamed away, not left behind"


# ---------------------------------------------------------------------------
# mrd_browse — dataclass serializers
# ---------------------------------------------------------------------------

class TestAddressSerializers:
    def _addr(self) -> Address:
        return Address(
            lat=-33.9789822, lon=18.5455264,
            street_number="118B", street_name="Pluto Road",
            suburb="Surrey Estate", town="Cape Town",
            postal_code="7764", province="Western Cape",
            building_type="house", label="home", location_id=210975076,
        )

    def test_as_query_has_landing_items_fields(self):
        q = self._addr().as_query()
        # Exact key set that the landing-items v7 endpoint takes.
        assert q.keys() == {
            "lat", "lon", "street_number", "street_name",
            "suburb", "town", "postal_code", "vertical",
        }
        assert q["vertical"] == "restaurant"
        assert q["lat"] == -33.9789822

    def test_as_cart_customer_nests_geo(self):
        c = self._addr().as_cart_customer()
        assert c["geo_location"] == {"lat": -33.9789822, "lon": 18.5455264}
        assert c["province"] == "Western Cape"
        assert c["label"] == "home"
        assert c["building_type"] == "house"
        # The cart shape explicitly OMITS town — captured 2026-12-26.
        # If this becomes present, the capture needs re-checking.
        assert "town" not in c


class TestSavedAddressSerializers:
    def _sa(self) -> SavedAddress:
        return SavedAddress(
            latitude="-33.9789822",   # strings, not floats
            longitude="18.5455264",
            street_number="118B",
            street_name="Pluto Road",
            suburb="Surrey Estate",
            town="Cape Town",
            province="Western Cape",
            postal_code="7764",
            building_type="house",
            label="home",
            complex="",
            saved_delivery_instruction="",
            location_id=210975076,
        )

    def test_as_dict_round_trip(self):
        d = self._sa().as_dict()
        assert d["latitude"] == "-33.9789822"
        assert d["longitude"] == "18.5455264"
        assert "lat" not in d and "lon" not in d  # saved uses latitude/longitude
        assert d["location_id"] == 210975076

    def test_as_dict_omits_location_id_when_unset(self):
        sa = self._sa()
        sa.location_id = None
        d = sa.as_dict()
        assert "location_id" not in d

    def test_as_delete_payload_sets_marker(self):
        d = self._sa().as_delete_payload()
        assert d["label"] == SavedAddress.DELETE_MARKER == "_DELETE_ME_"
        # Everything else is preserved — server matches on the other fields.
        assert d["latitude"] == "-33.9789822"
        assert d["street_number"] == "118B"


class TestCartItemSerializers:
    def _item(self) -> CartItem:
        return CartItem(
            section_id=111,
            item_id=222,
            variant_id=333,
            quantity=2,
            options=[{"id": 10, "items": [{"id": 1}, {"id": 2}]}],
            extras=[],
            addons=[],
        )

    def test_as_quote_has_no_restaurant_or_menu(self):
        q = self._item().as_quote()
        assert q["section_id"] == 111
        assert q["quantity"] == 2
        assert q["options"][0]["items"] == [{"id": 1}, {"id": 2}]
        # cart_quote carries restaurant/menu at the top level, NOT per-item.
        assert "restaurant_id" not in q
        assert "menu_id" not in q

    def test_as_add_adds_restaurant_and_menu(self):
        a = self._item().as_add(restaurant_id=555, menu_id=777)
        assert a["restaurant_id"] == 555
        assert a["menu_id"] == 777
        assert a["item_id"] == 222

    def test_default_lists_not_shared(self):
        # Belt-and-braces: default_factory=list, not a shared list.
        a = CartItem(section_id=1, item_id=1, variant_id=1)
        b = CartItem(section_id=2, item_id=2, variant_id=2)
        a.options.append({"id": 99})
        assert b.options == []


# ---------------------------------------------------------------------------
# mrd_browse — static helpers on MrDClient
# ---------------------------------------------------------------------------

class TestParseFooditem:
    def test_valid(self):
        # 2-part euro-separated path — the capture's shape.
        s = "222\u20ac111\u20ac777\u20ac555"
        parts = MrDClient.parse_fooditem(s)
        assert parts == {
            "item_id": 222, "section_id": 111,
            "menu_id": 777, "restaurant_id": 555,
        }

    def test_wrong_part_count(self):
        with pytest.raises(ValueError):
            MrDClient.parse_fooditem("222\u20ac111\u20ac777")

    def test_non_numeric_part(self):
        with pytest.raises(ValueError):
            MrDClient.parse_fooditem("x\u20ac111\u20ac777\u20ac555")


class TestParsePayuRedirect:
    def test_paymentsos_canonical_succeeded(self):
        url = "https://api.mrdfood.com/payu_redirect/?status=Succeeded&payment_id=P1"
        parsed = MrDClient.parse_payu_redirect(url)
        assert parsed["status"] == "Succeeded"
        assert parsed["succeeded"] is True
        assert parsed["payment_id"] == "P1"

    def test_paymentsos_succeed_short_form(self):
        # Mr D has been observed sending "Succeed" (without the trailing d).
        url = "https://api.mrdfood.com/payu_redirect/?status=Succeed"
        assert MrDClient.parse_payu_redirect(url)["succeeded"] is True

    def test_paymentsos_failed(self):
        url = "https://api.mrdfood.com/payu_redirect/?status=Failed"
        parsed = MrDClient.parse_payu_redirect(url)
        assert parsed["status"] == "Failed"
        assert parsed["succeeded"] is False

    def test_frontend_success(self):
        url = "https://www.mrd.com/profile/cards?section=payment&payu_result=success"
        parsed = MrDClient.parse_payu_redirect(url)
        assert parsed["payu_result"] == "success"
        assert parsed["succeeded"] is True

    def test_frontend_failure(self):
        url = "https://www.mrd.com/profile/cards?section=payment&payu_result=failure"
        parsed = MrDClient.parse_payu_redirect(url)
        assert parsed["payu_result"] == "failure"
        assert parsed["succeeded"] is False

    def test_no_outcome_is_none(self):
        url = "https://www.mrd.com/profile/cards?section=payment"
        assert MrDClient.parse_payu_redirect(url)["succeeded"] is None

    def test_carries_auth_and_payment_ids(self):
        url = ("https://api.mrdfood.com/payu_redirect/?"
               "status=Succeeded&payment_id=P1&authorization_id=A1"
               "&success_url=https%3A%2F%2Fok&fail_url=https%3A%2F%2Ffail")
        parsed = MrDClient.parse_payu_redirect(url)
        assert parsed["payment_id"] == "P1"
        assert parsed["authorization_id"] == "A1"
        assert parsed["success_url"] == "https://ok"
        assert parsed["fail_url"] == "https://fail"


# ---------------------------------------------------------------------------
# mrd_browse — MrDClient reads that we can fake without a network
# ---------------------------------------------------------------------------

class TestAddressesExtraction:
    """addresses() tolerates the profile shape moving around a bit."""
    def test_top_level_list(self):
        c = MrDClient(token="t", user_id=1, device_id="d")
        c.profile = lambda: {"saved_addresses": [{"label": "home"}]}
        assert c.addresses() == [{"label": "home"}]

    def test_nested_under_user(self):
        c = MrDClient(token="t", user_id=1, device_id="d")
        c.profile = lambda: {"user": {"saved_addresses": [{"label": "work"}]}}
        assert c.addresses() == [{"label": "work"}]

    def test_nested_under_data(self):
        c = MrDClient(token="t", user_id=1, device_id="d")
        c.profile = lambda: {"data": {"saved_addresses": [{"label": "other"}]}}
        assert c.addresses() == [{"label": "other"}]

    def test_user_is_literal_none(self):
        # The bug fixed in this audit: p["user"] can be None, not just missing.
        c = MrDClient(token="t", user_id=1, device_id="d")
        c.profile = lambda: {"user": None}
        assert c.addresses() == []

    def test_empty_profile(self):
        c = MrDClient(token="t", user_id=1, device_id="d")
        c.profile = lambda: {}
        assert c.addresses() == []

    def test_profile_returns_none(self):
        c = MrDClient(token="t", user_id=1, device_id="d")
        c.profile = lambda: None
        assert c.addresses() == []

    def test_saved_addresses_not_a_list(self):
        c = MrDClient(token="t", user_id=1, device_id="d")
        # If the key exists but holds something non-list, fall through.
        c.profile = lambda: {"saved_addresses": "oops"}
        assert c.addresses() == []


class TestFindOffersGuards:
    """find_offers() shouldn't crash on malformed layouts — Mr D has been
    seen returning layout: None for zero-coverage addresses."""

    def test_layout_is_none(self):
        c = MrDClient(token="t", user_id=1, device_id="d")
        c.landing_items = lambda addr: {"layout": None}
        addr = Address(lat=0.0, lon=0.0, street_number="", street_name="",
                       suburb="", town="", postal_code="")
        assert c.find_offers(addr) == []

    def test_feed_is_none(self):
        c = MrDClient(token="t", user_id=1, device_id="d")
        c.landing_items = lambda addr: None
        addr = Address(lat=0.0, lon=0.0, street_number="", street_name="",
                       suburb="", town="", postal_code="")
        assert c.find_offers(addr) == []

    def test_layout_has_non_dict_entries(self):
        c = MrDClient(token="t", user_id=1, device_id="d")
        c.landing_items = lambda addr: {"layout": [None, "oops", {"type": "x"}]}
        addr = Address(lat=0.0, lon=0.0, street_number="", street_name="",
                       suburb="", town="", postal_code="")
        # None of the entries hit a BANNER_SECTION, so just no crash + empty.
        assert c.find_offers(addr) == []


class TestRemoveCartItemValidation:
    def test_negative_index_raises(self):
        c = MrDClient(token="t", user_id=1, device_id="d")
        with pytest.raises(ValueError):
            c.remove_cart_item("cart-abc", -1)

    def test_non_int_raises(self):
        c = MrDClient(token="t", user_id=1, device_id="d")
        with pytest.raises(ValueError):
            c.remove_cart_item("cart-abc", "0")  # type: ignore[arg-type]


class TestFromAuth:
    def test_shares_session_and_fields(self):
        import requests as _requests
        sess = _requests.Session()
        fake_auth = MagicMock()
        fake_auth.token = "T"
        fake_auth.user_id = 42
        fake_auth.device_id = "x" * 32
        fake_auth.session = sess
        c = MrDClient.from_auth(fake_auth)
        assert c.token == "T"
        assert c.user_id == 42
        assert c.device_id == "x" * 32
        assert c.session is sess  # shared instance, not copy


class TestDefaultPaymentMethods:
    def test_module_and_class_match(self):
        # The class alias has to stay in sync with the module-level definition
        # or old-style callers (client.DEFAULT_PAYMENT_METHODS) and new-style
        # callers (DEFAULT_PAYMENT_METHODS) will disagree.
        assert MrDClient.DEFAULT_PAYMENT_METHODS is DEFAULT_PAYMENT_METHODS

    def test_providers_present(self):
        providers = {m["provider"] for m in DEFAULT_PAYMENT_METHODS}
        assert providers == {"payu", "stitch", "ipay", "cash", "ebucks"}
