"""Stripe as a wallet processor for Google Pay tokens (app.core.wallets): no network, in-memory database."""

import json
from decimal import Decimal
from types import SimpleNamespace
from unittest.mock import MagicMock
from urllib.parse import parse_qs

import httpx
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.wallets import FAILED, GOOGLE_PAY, REQUIRES_ACTION, SUCCEEDED, WalletContext
from app.db.base import Base
from app.plugins.stripe.client import StripeClient
from app.plugins.stripe.errors import StripeCheckoutError
from app.plugins.stripe.models import StripeCheckoutSessionORM
from app.plugins.stripe.wallet import StripeWalletProcessor, stripe_wallet_processor, token_id
from app.schemas.wallets import WalletPayRequest
from app.services.currency.presentment import ChargeQuote

TOKEN = json.dumps({"id": "tok_visa_123", "object": "token", "card": {"last4": "4242"}})


@pytest.fixture
def session():
    import app.db.models  # noqa: F401  (registers every table)
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    with sessionmaker(bind=engine)() as db:
        yield db


class _Stripe:
    """Fake Stripe API: records requests, answers PaymentIntents with the configured status."""

    def __init__(self, status="succeeded", amount=3000):
        self.status, self.amount, self.requests = status, amount, []

    def handler(self, request: httpx.Request) -> httpx.Response:
        body = parse_qs(request.content.decode()) if request.content else {}
        self.requests.append((request.method, request.url.path, body))
        intent = {"id": "pi_1", "status": self.status, "amount": self.amount, "amount_received": self.amount,
                  "currency": "eur", "client_secret": "pi_1_secret"}
        return httpx.Response(200, json=intent)

    def client(self):
        return StripeClient(secret_key="sk_test_x", publishable_key="pk_test_x", transport=httpx.MockTransport(self.handler))


def _ctx(session, orders=None):
    quote = SimpleNamespace(total=30.0, lines=[SimpleNamespace(snapshot=lambda: {"product_id": 1, "quantity": 1})])
    charges = MagicMock()
    charges.charge.return_value = ChargeQuote(Decimal("30.00"), "EUR", Decimal("30.00"), "EUR", Decimal("1"))
    if orders is None:
        orders = MagicMock()
        orders.create_order.return_value = SimpleNamespace(id=9, order_number="ORD-9", total_amount=30.0)
    return WalletContext(session=session, user=SimpleNamespace(id=7), quote=lambda _r: quote, charges=charges,
                         orders=orders, store_name="Zen", store_country="IT")


def _request():
    return WalletPayRequest(items=[{"product_id": 1, "quantity": 1}], token=TOKEN, shipping_country="IT")


def test_token_id():
    assert token_id(TOKEN) == "tok_visa_123"
    for bad in ("", "not json", json.dumps({"id": "pm_1"}), json.dumps(["tok_1"])):
        with pytest.raises(StripeCheckoutError):
            token_id(bad)


def test_client_config_gives_google_pay_the_stripe_gateway(session):
    config = StripeWalletProcessor(_Stripe().client()).client_config(GOOGLE_PAY, _request(), _ctx(session))
    params = config["tokenization"]["parameters"]
    assert config["tokenization"]["type"] == "PAYMENT_GATEWAY"
    assert (params["gateway"], params["stripe:publishableKey"], params["stripe:version"]) == ("stripe", "pk_test_x", "2018-10-31")
    assert (config["amount"], config["currency"], config["country_code"]) == ("30.00", "EUR", "IT")


def test_successful_payment_places_the_order_once(session):
    fake = _Stripe()
    ctx = _ctx(session)
    result = StripeWalletProcessor(fake.client()).start(GOOGLE_PAY, TOKEN, _request(), ctx)
    assert (result.status, result.order_number, result.reference) == (SUCCEEDED, "ORD-9", "pi_1")
    method, path, body = fake.requests[0]
    assert (method, path) == ("POST", "/v1/payment_intents")
    assert body["amount"] == ["3000"] and body["currency"] == ["eur"]  # the server-side quote, never the client's
    assert body["payment_method_data[card][token]"] == ["tok_visa_123"] and body["confirm"] == ["true"]
    tx = session.query(StripeCheckoutSessionORM).one()
    assert (tx.status, tx.payment_intent_id, tx.order_id, tx.payment_method) == ("COMPLETED", "pi_1", 9, "Google Pay (Stripe)")
    assert TOKEN not in json.dumps(tx.shipping_info) and "tok_visa_123" not in str(tx.__dict__)  # never stored

    again = StripeWalletProcessor(fake.client()).confirm(GOOGLE_PAY, "pi_1", ctx)
    assert again.status == SUCCEEDED and ctx.orders.create_order.call_count == 1


def test_3ds_needs_the_browser_step_then_confirm(session):
    fake = _Stripe(status="requires_action")
    ctx = _ctx(session)
    processor = StripeWalletProcessor(fake.client())
    result = processor.start(GOOGLE_PAY, TOKEN, _request(), ctx)
    assert result.status == REQUIRES_ACTION
    assert result.client_action == {"type": "stripe_next_action", "client_secret": "pi_1_secret", "publishable_key": "pk_test_x"}
    assert ctx.orders.create_order.call_count == 0
    fake.status = "succeeded"
    assert processor.confirm(GOOGLE_PAY, "pi_1", ctx).status == SUCCEEDED
    assert ctx.orders.create_order.call_count == 1


def test_amount_mismatch_never_places_an_order(session):
    ctx = _ctx(session)
    with pytest.raises(StripeCheckoutError, match="Amount reconciliation"):
        StripeWalletProcessor(_Stripe(amount=100).client()).start(GOOGLE_PAY, TOKEN, _request(), ctx)
    assert ctx.orders.create_order.call_count == 0


def test_declined_and_foreign_sessions(session):
    ctx = _ctx(session)
    assert StripeWalletProcessor(_Stripe(status="requires_payment_method").client()).start(GOOGLE_PAY, TOKEN, _request(), ctx).status == FAILED
    other = _ctx(session)
    other = WalletContext(**{**other.__dict__, "user": SimpleNamespace(id=99)})
    with pytest.raises(StripeCheckoutError):
        StripeWalletProcessor(_Stripe().client()).confirm(GOOGLE_PAY, "pi_1", other)


def test_processor_availability():
    assert stripe_wallet_processor({}, allow_simulation=False) is None
    assert stripe_wallet_processor({"stripe_secret_key": "sk_test_1", "stripe_public_key": "pk_test_1"}, False) is not None
    simulated = stripe_wallet_processor({}, allow_simulation=True)
    assert simulated is not None and simulated.supports(GOOGLE_PAY) and not simulated.supports("apple_pay")
