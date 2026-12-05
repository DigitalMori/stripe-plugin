"""Stripe manual capture: authorize at checkout, capture when the order ships, release when it is cancelled."""

import json
from decimal import Decimal
from types import SimpleNamespace
from unittest.mock import MagicMock
from urllib.parse import parse_qs

import httpx
import pytest

from app.plugins.stripe.captures import StripeCaptureGateway
from app.plugins.stripe.checkout import StripeCheckoutService
from app.plugins.stripe.client import StripeClient
from app.plugins.stripe.errors import StripeCheckoutError
from app.plugins.stripe.finalizer import StripeOrderFinalizer
from app.plugins.stripe.methods import capture_on_shipment_enabled
from app.plugins.stripe.reconciliation import is_payment_authorized, is_payment_pending, verify_paid_session
from app.plugins.stripe.webhooks import StripeWebhookHandler

PI = "pi_123"


def _session(intent_status="requires_capture", payment_status="unpaid", **extra):
    return {"id": "cs_1", "status": "complete", "payment_status": payment_status, "amount_total": 1000, "currency": "eur",
            "payment_intent": {"id": PI, "status": intent_status, "latest_charge": {"refunded": False}}, **extra}


def _tx(**overrides):
    values = dict(id=1, session_id="cs_1", user_id=7, payment_intent_id=PI, order_id=5, status="AUTHORIZED",
                  amount=Decimal("10.00"), currency="EUR")
    values.update(overrides)
    return SimpleNamespace(**values)


# ---- reconciliation ------------------------------------------------------------------------------------------

def test_a_held_card_is_authorized_whatever_payment_status_says():
    assert is_payment_authorized(_session()) and is_payment_authorized(_session(payment_status="paid"))
    assert not is_payment_authorized(_session(intent_status="succeeded", payment_status="paid"))
    assert not is_payment_authorized({"status": "open", "payment_intent": {"status": "requires_capture"}})
    assert not is_payment_authorized({"status": "complete", "payment_intent": "pi_1"})


def test_an_authorized_session_is_not_a_delayed_payment_but_a_sepa_one_still_is():
    assert not is_payment_pending(_session())
    assert is_payment_pending({"status": "complete", "payment_status": "unpaid", "payment_intent": {"status": "processing"}})


def test_an_authorized_session_settles_the_snapshot_and_an_unauthorized_unpaid_one_does_not():
    assert verify_paid_session(_session(), _tx(order_id=None)) == PI
    with pytest.raises(StripeCheckoutError):
        verify_paid_session(_session(intent_status="processing"), _tx(order_id=None))
    with pytest.raises(StripeCheckoutError):
        verify_paid_session(_session(amount_total=999), _tx(order_id=None))  # amount still reconciled


# ---- checkout ---------------------------------------------------------------------------------------------------

def _start(capture):
    client = MagicMock(is_configured=True, environment="test")
    client.create_checkout_session.return_value = {"id": "cs_1", "url": "https://checkout.stripe.com/c/pay/cs_1"}
    service = StripeCheckoutService(client, MagicMock(), MagicMock(), MagicMock(), MagicMock(), "Shop", False,
                                    capture_on_shipment=capture)
    charge = SimpleNamespace(amount=10, currency="EUR", base_amount=10, base_currency="EUR", exchange_rate=1)
    request = SimpleNamespace(shipping_email="a@b.it", wallet="card", locale=None, items=[], delivery_method=None,
                              model_dump=lambda **kw: {}, discount_codes=None, customer_notes=None)
    service._start_provider_session(charge, request, SimpleNamespace(id=1, email="a@b.it"), "https://s/ok", "https://s/ko")
    return client.create_checkout_session.call_args


def test_the_session_asks_for_manual_capture_only_when_the_store_chose_it():
    assert _start(True).args[0]["payment_intent_data"]["capture_method"] == "manual"
    assert "capture_method" not in _start(False).args[0]["payment_intent_data"]
    assert _start(True).kwargs["idempotency_key"] != _start(False).kwargs["idempotency_key"]


def test_the_setting_reads_booleans_and_text():
    assert capture_on_shipment_enabled({"stripe_capture_on_shipment": True})
    assert capture_on_shipment_enabled({"stripe_capture_on_shipment": "true"})
    assert not capture_on_shipment_enabled({"stripe_capture_on_shipment": False})
    assert not capture_on_shipment_enabled({}) and not capture_on_shipment_enabled(None)


# ---- finalizer ------------------------------------------------------------------------------------------------

def _finalizer():
    sessions = MagicMock()
    sessions.lock.side_effect = lambda t: t
    finalizer = StripeOrderFinalizer.__new__(StripeOrderFinalizer)
    finalizer._sessions, finalizer._environment = sessions, "test"
    return finalizer


def test_a_held_payment_stays_authorized_after_its_order_is_created():
    finalizer, tx = _finalizer(), _tx(order_id=None, status="CREATED", payment_intent_id=None)
    finalizer.record_payment(tx, PI, authorized=True)
    assert tx.status == "AUTHORIZED" and tx.payment_intent_id == PI
    finalizer._complete(tx, 5)
    assert tx.status == "AUTHORIZED" and tx.order_id == 5
    finalizer.record_payment(tx, PI, authorized=False)  # a later confirmation never turns a held payment into a taken one
    assert tx.status == "AUTHORIZED"


def test_a_payment_taken_at_once_still_completes():
    finalizer, tx = _finalizer(), _tx(order_id=None, status="CREATED", payment_intent_id=None)
    finalizer.record_payment(tx, PI)
    assert tx.status == "PAID"
    finalizer._complete(tx, 5)
    assert tx.status == "COMPLETED"


# ---- webhook ---------------------------------------------------------------------------------------------------

def _webhook(tx, current):
    handler = StripeWebhookHandler.__new__(StripeWebhookHandler)
    handler._sessions = MagicMock(get_by_session_id=MagicMock(return_value=tx))
    handler._client = MagicMock(environment="test", retrieve_checkout_session=MagicMock(return_value=current))
    handler._finalizer = MagicMock()
    handler._user_loader = lambda _id: SimpleNamespace(id=7)
    handler._finalizer.record_payment.side_effect = lambda t, pi, authorized=False: t
    return handler


def test_the_completed_event_of_a_held_card_creates_the_order_as_authorized():
    handler = _webhook(_tx(order_id=None, status="CREATED"), _session())
    assert handler._settle({"id": "cs_1", "payment_status": "unpaid"}, "checkout.session.completed") is True
    assert handler._finalizer.record_payment.call_args.kwargs["authorized"] is True
    handler._finalizer.finalize_paid_session.assert_called_once()


def test_the_completed_event_of_a_delayed_method_waits_for_the_async_event():
    handler = _webhook(_tx(order_id=None, status="CREATED"), _session(intent_status="processing"))
    assert handler._settle({"id": "cs_1", "payment_status": "unpaid"}, "checkout.session.completed") is True
    handler._finalizer.finalize_paid_session.assert_not_called()


# ---- gateway ---------------------------------------------------------------------------------------------------

class _Sessions:
    def __init__(self, tx):
        self.tx, self.commits = tx, 0

    def get_by_payment_intent(self, pi):
        return self.tx if self.tx and self.tx.payment_intent_id == pi else None

    def get_by_order_id(self, order_id):
        return self.tx if self.tx and self.tx.order_id == order_id else None

    def lock(self, tx):
        return tx

    def commit(self):
        self.commits += 1


def _gateway(tx, routes):
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append((request.method, request.url.path, dict(request.headers).get("idempotency-key")))
        status, body = routes.get((request.method, request.url.path), (200, {}))
        return httpx.Response(status, json=body)

    client = StripeClient("sk_test_" + "a" * 30, transport=httpx.MockTransport(handler))
    return StripeCaptureGateway(client, _Sessions(tx)), seen


def test_only_an_authorized_payment_of_the_order_is_pending():
    assert _gateway(_tx(), {})[0].pending_capture_for_order(5) == PI
    assert _gateway(_tx(), {})[0].pending_capture_for_order(6) is None
    assert _gateway(_tx(status="COMPLETED"), {})[0].pending_capture_for_order(5) is None


def test_capture_takes_the_money_with_the_idempotency_key_and_marks_the_payment_completed():
    tx = _tx()
    gateway, seen = _gateway(tx, {("POST", f"/v1/payment_intents/{PI}/capture"): (200, {"id": PI, "status": "succeeded"})})
    assert gateway.capture(PI, idempotency_key="zenshop-capture-order-5").success
    assert seen == [("POST", f"/v1/payment_intents/{PI}/capture", "zenshop-capture-order-5")]
    assert tx.status == "COMPLETED"


def test_capturing_what_was_already_captured_is_a_success():
    tx = _tx()
    gateway, _ = _gateway(tx, {
        ("POST", f"/v1/payment_intents/{PI}/capture"): (400, {"error": {"message": "already captured"}}),
        ("GET", f"/v1/payment_intents/{PI}"): (200, {"id": PI, "status": "succeeded"}),
    })
    assert gateway.capture(PI).success and tx.status == "COMPLETED"


def test_an_expired_authorization_fails_the_capture_with_a_clear_reason_and_changes_nothing():
    tx = _tx()
    gateway, _ = _gateway(tx, {
        ("POST", f"/v1/payment_intents/{PI}/capture"): (400, {"error": {"message": "canceled"}}),
        ("GET", f"/v1/payment_intents/{PI}"): (200, {"id": PI, "status": "canceled"}),
    })
    result = gateway.capture(PI)
    assert not result.success and "expired" in result.error_message and tx.status == "AUTHORIZED"


def test_when_stripe_cannot_be_reached_the_capture_fails_and_can_be_retried():
    tx = _tx()
    gateway, _ = _gateway(tx, {("POST", f"/v1/payment_intents/{PI}/capture"): (500, {}), ("GET", f"/v1/payment_intents/{PI}"): (500, {})})
    result = gateway.capture(PI)
    assert not result.success and "Try again" in result.error_message and tx.status == "AUTHORIZED"


def test_void_releases_the_authorization_and_an_already_lapsed_one_counts_as_released():
    tx = _tx()
    gateway, seen = _gateway(tx, {("POST", f"/v1/payment_intents/{PI}/cancel"): (200, {"id": PI, "status": "canceled"})})
    assert gateway.void(PI, idempotency_key="zenshop-void-order-5").success and tx.status == "VOIDED"
    assert seen[0][1].endswith("/cancel")
    tx2 = _tx()
    lapsed, _ = _gateway(tx2, {
        ("POST", f"/v1/payment_intents/{PI}/cancel"): (400, {"error": {"message": "already canceled"}}),
        ("GET", f"/v1/payment_intents/{PI}"): (200, {"id": PI, "status": "canceled"}),
    })
    assert lapsed.void(PI).success and tx2.status == "VOIDED"


def test_a_payment_that_is_not_waiting_for_a_capture_is_refused_and_simulations_move_no_money():
    assert not _gateway(_tx(status="COMPLETED"), {})[0].capture(PI).success
    assert not _gateway(None, {})[0].void(PI).success
    sim = _tx(payment_intent_id="sim_pi_x")
    gateway, seen = _gateway(sim, {})
    assert gateway.capture("sim_pi_x").success and not seen and sim.status == "COMPLETED"
