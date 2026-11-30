"""Security regression tests for the 2026-11-30 assessment findings."""

import hashlib
import hmac
import json
import time
from types import SimpleNamespace

import pytest
from pydantic import ValidationError

from app.plugins.stripe.client import StripeAPIError, StripeClient, StripeSignatureError
from app.plugins.stripe.errors import StripeCheckoutError
from app.plugins.stripe.reconciliation import verify_paid_intent, verify_paid_session
from app.plugins.stripe.router import _same_origin_url
from app.plugins.stripe.schemas import CreateStripeSessionRequest


def test_publishable_key_rejects_secret_prefixes():
    for bad_key in ("sk_live_secret", "rk_live_restricted", "whsec_webhook", "arbitrary"):
        client = StripeClient(secret_key="sk_test_123", publishable_key=bad_key)
        assert client.publishable_key == ""
    good = StripeClient(secret_key="sk_test_123", publishable_key="pk_test_abc")
    assert good.publishable_key == "pk_test_abc"


def test_environment_checks_key_prefix_not_substring():
    assert StripeClient(secret_key="sk_test_abc_live_xyz").environment == "test"
    assert StripeClient(secret_key="rk_test_abc_live_xyz").environment == "test"
    assert StripeClient(secret_key="sk_live_abc").environment == "live"
    assert StripeClient(secret_key="rk_live_abc").environment == "live"


def test_request_requires_configured_secret_key():
    client = StripeClient(secret_key="")
    with pytest.raises(StripeAPIError, match="not configured"):
        client.retrieve_checkout_session("cs_test_1")


def test_construct_event_rejects_oversized_or_duplicate_timestamp_headers():
    client = StripeClient(secret_key="sk_test_1", webhook_secret="whsec_test")
    payload = b'{"id":"evt_1","type":"checkout.session.completed"}'
    ts = str(int(time.time()))
    sig = hmac.new(b"whsec_test", f"{ts}.".encode() + payload, hashlib.sha256).hexdigest()

    # Duplicate t= must be rejected
    with pytest.raises(StripeSignatureError):
        client.construct_event(payload, f"t={ts},t={ts},v1={sig}")

    # Too many v1 signatures (>10) must be rejected
    many_v1 = ",".join(["v1=deadbeef"] * 11)
    with pytest.raises(StripeSignatureError):
        client.construct_event(payload, f"t={ts},{many_v1}")

    # Oversized header (>4096) must be rejected
    with pytest.raises(StripeSignatureError):
        client.construct_event(payload, f"t={ts},v1={sig}," + "a" * 4100)


def test_reconciliation_fails_closed_when_livemode_missing_in_live():
    tx = SimpleNamespace(session_id="cs_live_1", user_id=1, amount="10.00", currency="EUR")
    session_obj = {
        "id": "cs_live_1",
        "status": "complete",
        "payment_status": "paid",
        "amount_total": 1000,
        "currency": "eur",
        "payment_intent": "pi_live_1",
    }
    with pytest.raises(StripeCheckoutError):
        verify_paid_session(session_obj, tx, expected_livemode=True)

    intent_tx = SimpleNamespace(session_id="pi_live_1", user_id=1, amount="10.00", currency="EUR")
    intent_obj = {
        "id": "pi_live_1",
        "status": "succeeded",
        "amount_received": 1000,
        "currency": "eur",
    }
    with pytest.raises(StripeCheckoutError):
        verify_paid_intent(intent_obj, intent_tx, expected_livemode=True)


def test_same_origin_url_blocks_scheme_netloc_backslash_and_control_chars():
    from app.core.security import get_safe_base_url

    req = SimpleNamespace(
        base_url="http://localhost:8000/",
        headers={},
        url=SimpleNamespace(scheme="http", netloc="localhost:8000"),
    )
    base = get_safe_base_url(req).rstrip("/")
    for bad in ("https://evil.com/checkout", "//evil.com/checkout", "/\\evil.com", "/checkout\r\nSet-Cookie:a=1"):
        assert _same_origin_url(req, bad, "/checkout") == f"{base}/checkout"
    assert _same_origin_url(req, "/orders?tab=1&session_id=x", "/checkout") == f"{base}/orders?tab=1"


def test_discount_codes_element_length_bounded():
    with pytest.raises(ValidationError):
        CreateStripeSessionRequest(
            items=[{"product_id": 1, "quantity": 1}],
            discount_codes=["A" * 65],
        )


# ---- R3 security assessment regression tests (SEC-01 .. SEC-10) ----

def test_sec01_wallet_replay_never_auto_refunds_existing_order():
    """SEC-01: Replaying a Google Pay start() must NOT trigger an orphan auto-refund."""
    from decimal import Decimal
    from unittest.mock import MagicMock
    import httpx
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool
    import app.db.models  # noqa: F401
    from app.core.wallets import GOOGLE_PAY, SUCCEEDED, WalletContext
    from app.db.base import Base
    from app.plugins.stripe.wallet import StripeWalletProcessor
    from app.schemas.wallets import WalletPayRequest
    from app.services.currency.presentment import ChargeQuote

    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    requests_seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests_seen.append((request.method, request.url.path))
        return httpx.Response(200, json={
            "id": "pi_replay_1", "status": "succeeded", "amount": 3000,
            "amount_received": 3000, "currency": "eur", "livemode": False,
        })

    client = StripeClient(secret_key="sk_test_x", publishable_key="pk_test_x", transport=httpx.MockTransport(handler))
    token = json.dumps({"id": "tok_visa_replay"})
    req = WalletPayRequest(items=[{"product_id": 1, "quantity": 1}], token=token, shipping_country="IT")

    with sessionmaker(bind=engine)() as db:
        quote = SimpleNamespace(total=30.0, lines=[SimpleNamespace(snapshot=lambda: {"product_id": 1, "quantity": 1})])
        charges = MagicMock()
        charges.charge.return_value = ChargeQuote(Decimal("30.00"), "EUR", Decimal("30.00"), "EUR", Decimal("1"))
        orders = MagicMock()
        orders.create_order.return_value = SimpleNamespace(id=42, order_number="ORD-42", total_amount=30.0)
        ctx = WalletContext(session=db, user=SimpleNamespace(id=7), quote=lambda _r: quote, charges=charges,
                            orders=orders, store_name="Zen", store_country="IT")
        processor = StripeWalletProcessor(client)
        first = processor.start(GOOGLE_PAY, token, req, ctx)
        second = processor.start(GOOGLE_PAY, token, req, ctx)

        assert first.status == SUCCEEDED and second.status == SUCCEEDED
        assert second.order_id == 42
        assert orders.create_order.call_count == 1
        assert not any(path == "/v1/refunds" for _m, path in requests_seen)


def test_sec02_simulated_payment_blocked_in_live_and_configured_modes():
    """SEC-02: Simulated session/payment_intent cannot finalize in live or configured environments."""
    from unittest.mock import MagicMock
    from app.plugins.stripe.checkout import StripeCheckoutService
    from app.plugins.stripe.finalizer import StripeOrderFinalizer
    from app.plugins.stripe.schemas import ConfirmStripeSessionRequest

    sessions = MagicMock()
    sessions.lock.side_effect = lambda t: t
    orders = MagicMock()
    live_finalizer = StripeOrderFinalizer(sessions, orders, lambda _id: None, lambda _ref: None, environment="live")
    sim_tx = SimpleNamespace(session_id="sim_cs_1", user_id=7, status="PAID", payment_intent_id="sim_pi_1", order_id=None)

    with pytest.raises(StripeCheckoutError, match="Simulated payments are not enabled"):
        live_finalizer.record_payment(sim_tx, "sim_pi_1")
    with pytest.raises(StripeCheckoutError, match="Simulated payments are not enabled"):
        live_finalizer.finalize_paid_session(sim_tx, SimpleNamespace(id=7))

    client = MagicMock(is_configured=True, environment="live")
    sessions.get_by_session_id.return_value = sim_tx
    svc = StripeCheckoutService(client, sessions, MagicMock(), MagicMock(), live_finalizer, "Zen", allow_simulation=False)
    with pytest.raises(StripeCheckoutError, match="Simulated payments are not enabled"):
        svc.confirm_session(ConfirmStripeSessionRequest(session_id="sim_cs_1"), SimpleNamespace(id=7))


def test_sec03_create_refund_rejects_zero_negative_and_bool_amounts():
    """SEC-03: amount_units=0 or <=0 must not silently trigger a full refund."""
    client = StripeClient(secret_key="sk_test_1")
    for bad in (0, -100, True, False):
        with pytest.raises(ValueError, match="positive integer"):
            client.create_refund("pi_123", amount_units=bad)


def test_sec04_checkout_rejects_untrusted_redirect_url():
    """SEC-04: Server-side checkout URL validation rejects non-Stripe redirect targets."""
    from app.plugins.stripe.checkout import _is_valid_checkout_url

    assert _is_valid_checkout_url("https://checkout.stripe.com/c/pay/cs_test_123")
    for bad in (
        "http://checkout.stripe.com/c/pay/cs_test_123",
        "https://checkout.stripe.com.evil.com/pay",
        "https://user:pass@checkout.stripe.com/pay",
        "javascript:alert(1)",
        "https://checkout.stripe.com/pay\r\nX:1",
    ):
        assert not _is_valid_checkout_url(bad)


def test_sec05_client_key_mode_consistency_and_https_enforcement():
    """SEC-05: Mismatched live/test keys are discarded and non-HTTPS api_base is rejected."""
    assert StripeClient(secret_key="sk_live_1", publishable_key="pk_test_1").publishable_key == ""
    assert StripeClient(secret_key="sk_test_1", publishable_key="pk_live_1").publishable_key == ""
    assert StripeClient(secret_key="sk_live_1", publishable_key="pk_live_1").publishable_key == "pk_live_1"
    with pytest.raises(ValueError, match="HTTPS"):
        StripeClient(secret_key="sk_test_1", api_base="http://api.stripe.com/v1")


def test_sec06_create_session_handles_idempotent_integrity_error():
    """SEC-06: Duplicate session_id commit for same user returns idempotently instead of crashing."""
    from decimal import Decimal
    from unittest.mock import MagicMock
    from sqlalchemy.exc import IntegrityError
    from app.plugins.stripe.checkout import StripeCheckoutService
    from app.services.checkout import CheckoutQuote, QuotedLine
    from app.services.currency.presentment import ChargeQuote

    client = MagicMock(is_configured=True, environment="test")
    client.create_checkout_session.return_value = {"id": "cs_dup_1", "url": "https://checkout.stripe.com/c/cs_dup_1"}
    sessions = MagicMock()
    sessions.commit.side_effect = IntegrityError("INSERT", {}, Exception("UNIQUE"))
    sessions.get_by_session_id.return_value = SimpleNamespace(session_id="cs_dup_1", user_id=7)
    quoter = MagicMock()
    quoter.quote.return_value = CheckoutQuote([QuotedLine(1, "Tee", 1, 5, "Std", None, 30.0, 30.0)], 30.0, 0.0, 0.0)
    charges = MagicMock()
    charges.charge.return_value = ChargeQuote(Decimal("30.00"), "EUR", Decimal("30.00"), "EUR", Decimal("1"))
    svc = StripeCheckoutService(client, sessions, quoter, charges, MagicMock(), "Zen", allow_simulation=False)

    res = svc.create_session(CreateStripeSessionRequest(items=[{"product_id": 1, "quantity": 1}]), SimpleNamespace(id=7, email="a@b.c"), "https://s/ok", "https://s/ko")
    assert res["session_id"] == "cs_dup_1"
    sessions.rollback.assert_called_once()


def test_sec07_sanitize_stripe_error_strips_sensitive_fields():
    """SEC-07: Only safe metadata keys survive log sanitization."""
    from app.plugins.stripe.client import sanitize_stripe_error

    raw = {
        "type": "card_error",
        "code": "card_declined",
        "param": "card",
        "decline_code": "insufficient_funds",
        "payment_intent": {"id": "pi_1", "client_secret": "pi_1_secret_SENSITIVE"},
        "message": "Customer john@example.com card declined",
    }
    clean = sanitize_stripe_error(raw)
    assert clean == {"type": "card_error", "code": "card_declined", "param": "card", "decline_code": "insufficient_funds"}
    assert "payment_intent" not in clean and "message" not in clean


def test_sec08_strict_timestamp_json_object_and_int_amount_validation():
    """SEC-08: Reject non-ASCII timestamps, non-object JSON webhooks, and boolean amounts."""
    client = StripeClient(secret_key="sk_test_1", webhook_secret="whsec_test")
    ts = str(int(time.time()))
    arr_payload = b'[1, 2, 3]'
    arr_sig = hmac.new(b"whsec_test", f"{ts}.".encode() + arr_payload, hashlib.sha256).hexdigest()
    with pytest.raises(StripeSignatureError, match="JSON object"):
        client.construct_event(arr_payload, f"t={ts},v1={arr_sig}")

    unicode_ts = "١٧٠٠٠٠٠٠٠٠"
    obj_payload = b'{"id":"evt_1"}'
    uni_sig = hmac.new(b"whsec_test", f"{unicode_ts}.".encode() + obj_payload, hashlib.sha256).hexdigest()
    with pytest.raises(StripeSignatureError):
        client.construct_event(obj_payload, f"t={unicode_ts},v1={uni_sig}")

    tx = SimpleNamespace(session_id="cs_1", user_id=1, amount="0.01", currency="EUR")
    with pytest.raises(StripeCheckoutError, match="Amount reconciliation"):
        verify_paid_session(
            {"id": "cs_1", "status": "complete", "payment_status": "paid", "amount_total": True, "currency": "eur", "payment_intent": "pi_1"},
            tx,
        )


def test_sec10_same_origin_url_blocks_dot_traversal_and_webhook_signals_retry():
    """SEC-10: Dot-segments are rejected in _same_origin_url and deferred webhooks signal retry."""
    from unittest.mock import MagicMock
    from app.core.security import get_safe_base_url
    from app.plugins.stripe.webhooks import StripeWebhookHandler

    req = SimpleNamespace(
        base_url="http://localhost:8000/",
        headers={},
        url=SimpleNamespace(scheme="http", netloc="localhost:8000"),
    )
    base = get_safe_base_url(req).rstrip("/")
    assert _same_origin_url(req, "/checkout/../../admin", "/checkout") == f"{base}/checkout"

    client = StripeClient(secret_key="sk_test_1", webhook_secret="whsec_test")
    sessions = MagicMock()
    tx = SimpleNamespace(session_id="cs_retry_1", user_id=99, amount="10.00", currency="EUR", status="CREATED", order_id=None)
    sessions.get_by_session_id.return_value = tx
    finalizer = MagicMock()
    finalizer.record_payment.return_value = tx
    handler = StripeWebhookHandler(client, sessions, finalizer, user_loader=lambda _uid: None)

    payload = json.dumps({
        "id": "evt_retry_1", "type": "checkout.session.completed", "livemode": False,
        "data": {"object": {"id": "cs_retry_1", "status": "complete", "payment_status": "paid",
                            "amount_total": 1000, "currency": "eur", "payment_intent": "pi_retry_1"}},
    }).encode()
    ts = str(int(time.time()))
    sig = hmac.new(b"whsec_test", f"{ts}.".encode() + payload, hashlib.sha256).hexdigest()
    result = handler.handle(payload, f"t={ts},v1={sig}")
    assert result["status"] == "retry"
