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


# ---- R4 security assessment regression tests (R4-01 .. R4-06) ----

def _paid_tx(**overrides):
    values = dict(session_id="cs_r4_1", user_id=7, status="PAID", payment_intent_id="pi_r4_1", order_id=None,
                  amount=30.0, currency="EUR", base_amount=30.0, base_currency="EUR", exchange_rate=1.0,
                  payment_method="Stripe", cart_items=[{"product_id": 1, "quantity": 1}],
                  shipping_info={}, discount_codes=[], customer_notes=None)
    values.update(overrides)
    return SimpleNamespace(**values)


def test_r4_01_no_refund_when_order_was_committed_before_create_order_failed():
    """R4-01: create_order committed the order, then raised: keep the order, never refund the payment."""
    from unittest.mock import MagicMock
    from app.plugins.stripe.finalizer import STATUS_COMPLETED, StripeOrderFinalizer

    tx = _paid_tx()
    sessions = MagicMock()
    sessions.lock.side_effect = lambda t: t
    committed_order = SimpleNamespace(id=42, order_number="ORD-42", total_amount=30.0)
    lookups = iter([None, committed_order])  # before placement: none; after the failure: committed
    orders = MagicMock()
    orders.create_order.side_effect = RuntimeError("post-commit reload failed")
    refund = MagicMock()
    finalizer = StripeOrderFinalizer(sessions, orders, lambda _id: None, lambda _ref: next(lookups),
                                     environment="test", refund_payment=refund)

    order = finalizer.finalize_paid_session(tx, SimpleNamespace(id=7))

    assert order is committed_order
    refund.assert_not_called()
    sessions.rollback.assert_called_once()
    assert tx.status == STATUS_COMPLETED and tx.order_id == 42
    orders.update_status.assert_called_once_with(order_id=42, new_status="processing", current_user=SimpleNamespace(id=7))


def test_r4_01_refund_still_issued_when_no_order_exists():
    from unittest.mock import MagicMock
    from app.plugins.stripe.finalizer import STATUS_REFUNDED, StripeOrderFinalizer

    tx = _paid_tx()
    sessions = MagicMock()
    sessions.lock.side_effect = lambda t: t
    orders = MagicMock()
    orders.create_order.side_effect = RuntimeError("out of stock")
    refund = MagicMock()
    finalizer = StripeOrderFinalizer(sessions, orders, lambda _id: None, lambda _ref: None,
                                     environment="test", refund_payment=refund)
    with pytest.raises(StripeCheckoutError, match="automatically refunded"):
        finalizer.finalize_paid_session(tx, SimpleNamespace(id=7))
    refund.assert_called_once_with("pi_r4_1")
    assert tx.status == STATUS_REFUNDED


def test_r4_02_stale_unpaid_sessions_lose_their_pii_periodically():
    """R4-02 / R5-08: stale unpaid and settled snapshots are redacted; paid-but-unsettled ones are kept."""
    from datetime import timedelta
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool
    import app.db.models  # noqa: F401
    from app.core.utils import utc_now
    from app.db.base import Base
    from app.plugins.stripe import repository as repo_mod
    from app.plugins.stripe.models import StripeCheckoutSessionORM

    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    with sessionmaker(bind=engine)() as db:
        old = utc_now() - repo_mod.PII_RETENTION - timedelta(days=1)

        def row(sid, status, created):
            return StripeCheckoutSessionORM(session_id=sid, user_id=7, amount=1, currency="EUR", base_amount=1,
                                            base_currency="EUR", status=status, cart_items=[], created_at=created,
                                            shipping_info={"shipping_name": "Mario"}, customer_notes="note")
        db.add_all([row("cs_old", "CREATED", old), row("cs_paid", "PAID", old), row("cs_done", "COMPLETED", old),
                    row("cs_refunded", "REFUNDED", old), row("cs_new", "CREATED", utc_now())])
        db.commit()

        repo_mod._last_redaction = 0.0
        repo = repo_mod.StripeSessionRepository(db)
        assert repo_mod.redact_stale_pii_periodically(repo, clock=lambda: 1000.0) == 3
        assert repo_mod.redact_stale_pii_periodically(repo, clock=lambda: 1001.0) == 0  # throttled
        db.expire_all()
        by_id = {r.session_id: r for r in db.query(StripeCheckoutSessionORM)}
        assert by_id["cs_old"].shipping_info == {} and by_id["cs_old"].customer_notes is None
        assert by_id["cs_paid"].shipping_info == {"shipping_name": "Mario"}
        assert by_id["cs_done"].shipping_info == {} and by_id["cs_refunded"].customer_notes is None
        assert by_id["cs_new"].customer_notes == "note"


def test_r4_03_orphan_intent_is_cancelled_not_refunded_when_unpaid():
    """R4-03: an orphan wallet PaymentIntent waiting for 3-D Secure is cancelled (a refund would fail)."""
    from unittest.mock import MagicMock
    from app.plugins.stripe.wallet import release_orphan_intent

    client = MagicMock()
    release_orphan_intent(client, {"id": "pi_o1", "status": "requires_action"})
    client.cancel_payment_intent.assert_called_once()
    client.create_refund.assert_not_called()

    client = MagicMock()
    release_orphan_intent(client, {"id": "pi_o2", "status": "succeeded"})
    client.create_refund.assert_called_once()
    client.cancel_payment_intent.assert_not_called()


def test_r4_03_webhook_refunds_old_orphan_wallet_intent_and_defers_fresh_one():
    from unittest.mock import MagicMock
    from app.plugins.stripe import webhooks

    client = MagicMock(environment="test")
    sessions = MagicMock()
    sessions.get_by_session_id.return_value = None
    handler = webhooks.StripeWebhookHandler(client, sessions, MagicMock(), user_loader=lambda _uid: None)
    now = int(time.time())
    fresh = {"id": "pi_f", "status": "succeeded", "created": now, "metadata": {"wallet": "google_pay"}}
    assert handler._settle_intent(fresh) is False
    client.create_refund.assert_not_called()

    old = dict(fresh, id="pi_old", created=now - webhooks.ORPHAN_INTENT_GRACE_SECONDS - 5)
    assert handler._settle_intent(old) is True
    client.create_refund.assert_called_once()

    checkout_intent = {"id": "pi_cs", "status": "succeeded", "created": now - 9999, "metadata": {"zenshop_user_id": "7"}}
    assert handler._settle_intent(checkout_intent) is True
    assert client.create_refund.call_count == 1


def test_r4_04_non_ascii_signature_is_rejected_not_crashing():
    """R4-04: a non-ASCII v1 value raises StripeSignatureError (400), not TypeError (500)."""
    client = StripeClient(secret_key="sk_test_1", webhook_secret="whsec_test")
    ts = str(int(time.time()))
    with pytest.raises(StripeSignatureError, match="mismatch"):
        client.construct_event(b'{"id":"evt_1"}', f"t={ts},v1=é" + "a" * 63)


def test_r4_05_three_decimal_currencies_round_to_a_multiple_of_ten():
    """R4-05: KWD & co. are quoted at 2 decimals so Stripe's units end in 0 and fit Numeric(12, 2)."""
    from app.plugins.stripe.client import STRIPE_DECIMALS, stripe_exponent, stripe_unit_amount

    assert STRIPE_DECIMALS["KWD"] == 2 and stripe_exponent("KWD") == 3
    assert stripe_unit_amount("12.34", "KWD") == 12340


def test_r4_06_lookup_failures_log_only_sanitized_details(caplog):
    """R4-06: provider error messages are not written to the logs on lookups."""
    from unittest.mock import MagicMock
    from app.plugins.stripe.checkout import StripeCheckoutService

    client = MagicMock()
    client.retrieve_checkout_session.side_effect = StripeAPIError(
        "Stripe API error: customer john@example.com", status_code=404,
        details={"code": "resource_missing", "message": "customer john@example.com"},
    )
    svc = StripeCheckoutService(client, MagicMock(), MagicMock(), MagicMock(), MagicMock(), "Zen", allow_simulation=False)
    with pytest.raises(StripeCheckoutError):
        svc._retrieve("cs_test_1")
    assert "john@example.com" not in caplog.text and "resource_missing" in caplog.text


# ---- R5 security assessment regression tests (R5-01 .. R5-08) ----

def _signed(client_secret: bytes, event: dict):
    payload = json.dumps(event).encode()
    ts = str(int(time.time()))
    sig = hmac.new(client_secret, f"{ts}.".encode() + payload, hashlib.sha256).hexdigest()
    return payload, f"t={ts},v1={sig}"


def _finalizer_with_order(order_status):
    from unittest.mock import MagicMock
    from app.plugins.stripe.finalizer import StripeOrderFinalizer

    sessions = MagicMock()
    sessions.lock.side_effect = lambda t: t
    orders = MagicMock()
    order = SimpleNamespace(id=42, order_number="ORD-42", status=order_status, user_id=7)
    finalizer = StripeOrderFinalizer(sessions, orders, lambda _id: order, lambda _ref: order, environment="test")
    return finalizer, orders


@pytest.mark.parametrize("order_status, expected", [("processing", "cancelled"), ("pending", "cancelled"), ("shipped", None)])
def test_r5_01_full_refund_outside_checkout_cancels_unshipped_order(order_status, expected):
    from app.plugins.stripe.finalizer import STATUS_REFUNDED

    finalizer, orders = _finalizer_with_order(order_status)
    tx = _paid_tx(status="COMPLETED", order_id=42)
    finalizer.payment_refunded(tx, fully=True)
    assert tx.status == STATUS_REFUNDED
    if expected:
        orders.update_status.assert_called_once_with(order_id=42, new_status=expected)
    else:
        orders.update_status.assert_not_called()  # already shipped: critical log, manual review


def test_r5_01_partial_refund_and_dispute_never_cancel():
    finalizer, orders = _finalizer_with_order("processing")
    tx = _paid_tx(status="COMPLETED", order_id=42)
    finalizer.payment_refunded(tx, fully=False)
    assert tx.status == "COMPLETED"
    orders.update_status.assert_not_called()

    finalizer.payment_disputed(tx)
    orders.update_status.assert_called_once_with(order_id=42, new_status="pending")


def test_r5_01_webhook_routes_refund_and_dispute_events_by_payment_intent():
    from unittest.mock import MagicMock
    from app.plugins.stripe.webhooks import StripeWebhookHandler

    client = StripeClient(secret_key="sk_test_1", webhook_secret="whsec_test")
    tx = _paid_tx(status="COMPLETED", order_id=42)
    sessions = MagicMock()
    sessions.get_by_payment_intent.side_effect = lambda pi: tx if pi == "pi_r4_1" else None
    finalizer = MagicMock()
    handler = StripeWebhookHandler(client, sessions, finalizer, user_loader=lambda _uid: None)

    payload, sig = _signed(b"whsec_test", {"id": "evt_r5_ref", "type": "charge.refunded", "livemode": False,
                                           "data": {"object": {"id": "ch_1", "payment_intent": "pi_r4_1", "refunded": True}}})
    assert handler.handle(payload, sig)["status"] == "success"
    finalizer.payment_refunded.assert_called_once_with(tx, fully=True)

    payload, sig = _signed(b"whsec_test", {"id": "evt_r5_dsp", "type": "charge.dispute.created", "livemode": False,
                                           "data": {"object": {"id": "dp_1", "payment_intent": "pi_r4_1"}}})
    handler.handle(payload, sig)
    finalizer.payment_disputed.assert_called_once_with(tx)

    payload, sig = _signed(b"whsec_test", {"id": "evt_r5_unk", "type": "charge.refunded", "livemode": False,
                                           "data": {"object": {"id": "ch_2", "payment_intent": "pi_other", "refunded": True}}})
    handler.handle(payload, sig)
    assert finalizer.payment_refunded.call_count == 1  # unknown PaymentIntent: ignored


def test_r5_02_refunded_or_disputed_charge_never_settles_an_order():
    tx = SimpleNamespace(session_id="cs_r5", user_id=7, amount=10.0, currency="EUR")
    base = {"id": "cs_r5", "status": "complete", "payment_status": "paid", "amount_total": 1000, "currency": "eur"}

    def session_with(charge, pi_status="succeeded"):
        return dict(base, payment_intent={"id": "pi_r5", "status": pi_status, "latest_charge": charge})

    assert verify_paid_session(session_with({"id": "ch", "refunded": False, "amount_refunded": 0, "disputed": False}), tx) == "pi_r5"
    for charge in ({"amount_refunded": 100}, {"refunded": True}, {"disputed": True}):
        with pytest.raises(StripeCheckoutError):
            verify_paid_session(session_with(charge), tx)
    with pytest.raises(StripeCheckoutError):
        verify_paid_session(session_with(None, pi_status="processing"), tx)

    intent = {"id": "cs_r5", "status": "succeeded", "currency": "eur", "amount_received": 1000,
              "latest_charge": {"disputed": True}}
    with pytest.raises(StripeCheckoutError):
        verify_paid_intent(intent, tx)


def test_r5_02_retrievals_expand_the_latest_charge():
    import httpx

    seen = []

    def handler(request):
        seen.append(str(request.url))
        return httpx.Response(200, json={"id": "x"})

    client = StripeClient(secret_key="sk_test_1", transport=httpx.MockTransport(handler))
    client.retrieve_checkout_session("cs_test_1")
    client.retrieve_payment_intent("pi_test_1")
    assert "expand%5B%5D=payment_intent.latest_charge" in seen[0]
    assert "expand%5B%5D=latest_charge" in seen[1]


def test_r5_03_webhook_handler_runs_off_the_event_loop():
    import inspect
    from app.plugins.stripe import router as router_mod

    source = inspect.getsource(router_mod.handle_stripe_webhook)
    assert "run_in_threadpool(handler.handle" in source


def test_r5_04_checkout_session_expires_within_an_hour_and_retries_stay_identical():
    from unittest.mock import MagicMock
    from app.plugins.stripe import checkout as checkout_mod

    client = MagicMock(is_configured=True, environment="test")
    client.create_checkout_session.return_value = {"id": "cs_test_x", "url": "https://checkout.stripe.com/c/pay/x"}
    clock = iter([1_000_000.0, 1_000_010.0])
    service = checkout_mod.StripeCheckoutService(client, MagicMock(), MagicMock(), MagicMock(), MagicMock(),
                                                 "Shop", allow_simulation=False, clock=lambda: next(clock))
    charge = SimpleNamespace(amount=10, currency="EUR", base_amount=10, base_currency="EUR", exchange_rate=1)
    request = CreateStripeSessionRequest(items=[{"product_id": 1, "quantity": 1}])
    user = SimpleNamespace(id=7, email="a@b.co")
    service._start_provider_session(charge, request, user, "https://s/ok", "https://s/ko")
    service._start_provider_session(charge, request, user, "https://s/ok", "https://s/ko")
    (p1,), k1 = client.create_checkout_session.call_args_list[0]
    (p2,), k2 = client.create_checkout_session.call_args_list[1]
    assert p1["expires_at"] == p2["expires_at"] and k1 == k2
    assert 1800 <= p1["expires_at"] - 1_000_000 <= checkout_mod.SESSION_LIFETIME_SECONDS + 30


def test_r5_05_existing_order_of_another_user_is_never_bound_to_the_payment():
    from unittest.mock import MagicMock
    from app.plugins.stripe.finalizer import StripeOrderFinalizer

    sessions = MagicMock()
    sessions.lock.side_effect = lambda t: t
    foreign = SimpleNamespace(id=99, order_number="ORD-99", user_id=8, total_amount=30.0)
    orders = MagicMock()
    finalizer = StripeOrderFinalizer(sessions, orders, lambda _id: None, lambda _ref: foreign, environment="test")
    tx = _paid_tx()
    with pytest.raises(StripeCheckoutError):
        finalizer.finalize_paid_session(tx, SimpleNamespace(id=7))
    assert tx.order_id is None
    orders.update_status.assert_not_called()


def test_r5_06_recorded_payment_intent_is_never_replaced():
    from unittest.mock import MagicMock
    from app.plugins.stripe.finalizer import StripeOrderFinalizer

    sessions = MagicMock()
    sessions.lock.side_effect = lambda t: t
    finalizer = StripeOrderFinalizer(sessions, MagicMock(), lambda _id: None, lambda _ref: None, environment="test")
    tx = _paid_tx()
    assert finalizer.record_payment(tx, "pi_r4_1") is tx  # same intent: idempotent
    with pytest.raises(StripeCheckoutError):
        finalizer.record_payment(tx, "pi_attacker")
    assert tx.payment_intent_id == "pi_r4_1"


def test_r5_07_unreconciled_paid_webhook_raises_a_critical_alert(caplog):
    import logging
    from unittest.mock import MagicMock
    from app.plugins.stripe.webhooks import StripeWebhookHandler

    client = StripeClient(secret_key="sk_test_1", webhook_secret="whsec_test")
    tx = _paid_tx(session_id="cs_r5_7", status="CREATED", payment_intent_id=None, amount=30.0)
    sessions = MagicMock()
    sessions.get_by_session_id.return_value = tx
    handler = StripeWebhookHandler(client, sessions, MagicMock(), user_loader=lambda _uid: None)
    with caplog.at_level(logging.CRITICAL, logger="app.plugins.stripe.webhooks"):
        assert handler._settle({"id": "cs_r5_7", "status": "complete", "payment_status": "paid",
                                "amount_total": 1, "currency": "eur", "payment_intent": "pi_x"}) is True
    assert any(r.levelno == logging.CRITICAL and "Manual review" in r.getMessage() for r in caplog.records)
