"""Stripe plugin multi-currency: unit amounts, webhook signatures, session reconciliation and the charged currency.

Run from a ZenShop checkout (it needs ZenShop's conftest and database fixtures):
install the plugin as app/plugins/stripe, copy this file into ZenShop/tests/ and run pytest.
"""

import hashlib
import hmac
import json
from decimal import Decimal
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from app.plugins.stripe.checkout import StripeCheckoutService
from app.plugins.stripe.client import (
    StripeClient,
    StripeSignatureError,
    _flatten,
    stripe_unit_amount,
)
from app.plugins.stripe.errors import StripeCheckoutError, StripeSessionForbiddenError
from app.plugins.stripe.finalizer import StripeOrderFinalizer
from app.plugins.stripe.reconciliation import verify_paid_session
from app.plugins.stripe.schemas import ConfirmStripeSessionRequest, CreateStripeSessionRequest
from app.plugins.stripe.webhooks import StripeWebhookHandler
from app.services.checkout import CheckoutQuote, QuotedLine
from app.services.currency import PresentmentCurrencyPolicy
from app.services.currency.rates import parse_ecb_xml

ECB_XML = """<?xml version="1.0" encoding="UTF-8"?>
<gesmes:Envelope xmlns:gesmes="http://www.gesmes.org/xml/2002-08-01" xmlns="http://www.ecb.int/vocabulary/2002-08-01/eurofxref">
  <gesmes:subject>Reference rates</gesmes:subject>
  <Cube><Cube time="2026-11-24">
    <Cube currency="USD" rate="1.0850"/><Cube currency="JPY" rate="162.50"/>
    <Cube currency="GBP" rate="0.8400"/><Cube currency="HUF" rate="395.12"/>
    <Cube currency="ISK" rate="150.10"/><Cube currency="CHF" rate="0.9400"/>
  </Cube></Cube>
</gesmes:Envelope>"""


class FixedRates:
    def __init__(self, table=None):
        self.table = table if table is not None else parse_ecb_xml(ECB_XML)

    def current(self):
        return self.table


def _policy(base="EUR", enabled=("USD", "JPY", "GBP", "HUF", "ISK", "CHF", "EUR"), rates=None):
    return PresentmentCurrencyPolicy(base, enabled, rates or FixedRates())


def _quote(total=30.0):
    line = QuotedLine(1, "Tee", 1, 5, "Std", None, total, total)
    return CheckoutQuote([line], subtotal=total, discount_amount=0.0, shipping_fee=0.0)


# ---- Stripe ----------------------------------------------------------------------

def test_stripe_unit_amounts_and_form_encoding():
    assert stripe_unit_amount(Decimal("32.55"), "USD") == 3255
    assert stripe_unit_amount(1625, "JPY") == 1625
    assert stripe_unit_amount(4503, "ISK") == 450300  # zero-decimal, sent as two-decimal
    assert ("line_items[0][price_data][currency]", "usd") in _flatten(
        {"line_items": [{"price_data": {"currency": "usd"}}], "skip": None})


def _signed(secret, body, ts):
    sig = hmac.new(secret.encode(), f"{ts}.".encode() + body, hashlib.sha256).hexdigest()
    return f"t={ts},v1={sig}"


def test_stripe_webhook_signature_verification():
    client = StripeClient(secret_key="sk_test_x", webhook_secret="whsec_abc")
    body = json.dumps({"type": "ping"}).encode()
    assert client.construct_event(body, _signed("whsec_abc", body, 1000), clock=lambda: 1000)["type"] == "ping"
    with pytest.raises(StripeSignatureError):
        client.construct_event(body, _signed("whsec_other", body, 1000), clock=lambda: 1000)
    with pytest.raises(StripeSignatureError):
        client.construct_event(body, _signed("whsec_abc", body, 1000), clock=lambda: 5000)  # replayed
    with pytest.raises(StripeSignatureError):
        StripeClient(secret_key="sk_test_x").construct_event(body, _signed("", body, 1000))


def _stripe_tx(**kw):
    base = dict(session_id="cs_1", user_id=7, amount=32.55, currency="USD", base_amount=30.0, base_currency="EUR",
                exchange_rate=1.085, payment_method="Google Pay (Stripe)", status="CREATED",
                cart_items=[{"product_id": 1, "quantity": 1, "variant_id": 5}], shipping_info={},
                discount_codes=[], customer_notes=None, payment_intent_id=None, order_id=None)
    base.update(kw)
    return SimpleNamespace(**base)


def _paid_session(**kw):
    base = {"id": "cs_1", "status": "complete", "payment_status": "paid", "amount_total": 3255, "currency": "usd",
            "payment_intent": "pi_1"}
    base.update(kw)
    return base


def test_stripe_session_reconciliation():
    tx = _stripe_tx()
    assert verify_paid_session(_paid_session(), tx) == "pi_1"
    with pytest.raises(StripeCheckoutError, match="Amount reconciliation"):
        verify_paid_session(_paid_session(amount_total=3000), tx)
    with pytest.raises(StripeCheckoutError, match="Currency reconciliation"):
        verify_paid_session(_paid_session(currency="eur"), tx)
    with pytest.raises(StripeCheckoutError, match="not been completed"):
        verify_paid_session(_paid_session(payment_status="unpaid"), tx)


def _stripe(order_total=30.0, tx=None, configured=True, policy=None):
    client = MagicMock(is_configured=configured, environment="test")
    client.create_checkout_session.return_value = {"id": "cs_1", "url": "https://checkout.stripe.com/c/cs_1"}
    client.retrieve_checkout_session.return_value = _paid_session()
    sessions = MagicMock()
    sessions.lock.side_effect = lambda t: t
    sessions.get_by_session_id.return_value = tx
    quoter = MagicMock()
    quoter.quote.return_value = _quote()
    orders = MagicMock()
    orders.create_order.return_value = SimpleNamespace(id=9, order_number="ORD-9", total_amount=order_total)
    finalizer = StripeOrderFinalizer(sessions, orders, order_lookup=lambda _id: None,
                                     order_by_payment_reference=lambda _ref: None, environment="test")
    svc = StripeCheckoutService(client, sessions, quoter, policy or _policy(), finalizer, store_name="Zen",
                                allow_simulation=True)
    return svc, client, sessions, orders


def _session_request(**kw):
    base = dict(items=[{"product_id": 1, "quantity": 1}], currency="USD", wallet="google_pay")
    base.update(kw)
    return CreateStripeSessionRequest(**base)


def test_stripe_session_charges_customer_currency():
    svc, client, sessions, _ = _stripe()
    result = svc.create_session(_session_request(), SimpleNamespace(id=7, email="c@x.io"), "https://s/ok", "https://s/ko")
    params = client.create_checkout_session.call_args[0][0]
    price = params["line_items"][0]["price_data"]
    assert (price["currency"], price["unit_amount"]) == ("usd", 3255)
    assert params["client_reference_id"] == "7" and params["mode"] == "payment"
    tx = sessions.add.call_args[0][0]
    assert (tx.currency, tx.amount, tx.base_amount, tx.payment_method) == ("USD", 32.55, 30.0, "Google Pay (Stripe)")
    assert result["url"].startswith("https://checkout.stripe.com") and result["currency"] == "USD"


def test_stripe_session_quotes_and_keeps_the_vat_countries():
    """The countries decide the VAT (OSS, exports): the quote charged and the order placed must use them."""
    svc, client, sessions, _ = _stripe()
    request = _session_request(shipping_country="de", billing_country="FR", billing_same_as_shipping=False)
    svc.create_session(request, SimpleNamespace(id=7, email=None), "s", "c")
    kwargs = svc._quoter.quote.call_args.kwargs
    assert (kwargs["shipping_country"], kwargs["billing_country"]) == ("DE", "FR")
    info = sessions.add.call_args[0][0].shipping_info
    assert (info["shipping_country"], info["billing_country"]) == ("DE", "FR")
    with pytest.raises(ValueError):
        _session_request(shipping_country="Germany")


def test_stripe_zero_decimal_currency_session():
    svc, client, *_ = _stripe()
    svc.create_session(_session_request(currency="JPY", wallet="card"), SimpleNamespace(id=7, email=None), "s", "c")
    price = client.create_checkout_session.call_args[0][0]["line_items"][0]["price_data"]
    assert (price["currency"], price["unit_amount"]) == ("jpy", 4875)  # 30 EUR * 162.50


def test_stripe_confirm_places_order_once_with_charge():
    tx = _stripe_tx()
    svc, client, sessions, orders = _stripe(tx=tx)
    result = svc.confirm_session(ConfirmStripeSessionRequest(session_id="cs_1"), SimpleNamespace(id=7))
    assert result["order_number"] == "ORD-9" and tx.payment_intent_id == "pi_1" and tx.status == "COMPLETED"
    payload = orders.create_order.call_args.kwargs["payload"]
    assert payload.payment_method == "Google Pay (Stripe)" and payload.payment_reference == "pi_1"
    assert (payload.charge.currency, payload.charge.amount) == ("USD", 32.55)
    orders.update_status.assert_called_once()

    # Second confirmation: the existing order is reused, Stripe is not asked again.
    client.retrieve_checkout_session.reset_mock()
    svc._finalizer._order_lookup = lambda _id: SimpleNamespace(id=9, order_number="ORD-9")
    again = svc.confirm_session(ConfirmStripeSessionRequest(session_id="cs_1"), SimpleNamespace(id=7))
    assert again["idempotent"] and orders.create_order.call_count == 1
    client.retrieve_checkout_session.assert_not_called()


def test_stripe_confirm_rejects_other_users_and_unpaid_sessions():
    svc, client, *_ = _stripe(tx=_stripe_tx())
    with pytest.raises(StripeSessionForbiddenError):
        svc.confirm_session(ConfirmStripeSessionRequest(session_id="cs_1"), SimpleNamespace(id=8))
    client.retrieve_checkout_session.return_value = _paid_session(payment_status="unpaid")
    with pytest.raises(StripeCheckoutError):
        svc.confirm_session(ConfirmStripeSessionRequest(session_id="cs_1"), SimpleNamespace(id=7))


def test_stripe_unconfigured_requires_simulation():
    svc, *_ = _stripe(configured=False)
    svc._allow_simulation = False
    with pytest.raises(StripeCheckoutError, match="not configured"):
        svc.create_session(_session_request(), SimpleNamespace(id=7, email=None), "s", "c")


def test_stripe_webhook_settles_paid_session():
    tx = _stripe_tx()
    svc, client, sessions, orders = _stripe(tx=tx)
    import httpx
    # Settlement reads the session back from the Stripe API (here a local fake), never the event snapshot.
    real_client = StripeClient(secret_key="sk_test_x", webhook_secret="whsec_abc",
                               transport=httpx.MockTransport(lambda _req: httpx.Response(200, json=_paid_session())))
    handler = StripeWebhookHandler(real_client, sessions, svc._finalizer, user_loader=lambda _id: SimpleNamespace(id=7))
    body = json.dumps({"type": "checkout.session.completed", "data": {"object": _paid_session()}}).encode()
    import time as _time
    handler.handle(body, _signed("whsec_abc", body, int(_time.time())))
    assert tx.status == "COMPLETED" and orders.create_order.call_count == 1
