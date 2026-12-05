"""Stripe refunds through ZenShop returns (core contract ``OrderRefundGateway``)."""

import json
from decimal import Decimal
from types import SimpleNamespace
from urllib.parse import parse_qs

import httpx

from app.plugins.stripe.client import StripeClient
from app.plugins.stripe.refunds import StripeRefundGateway, charged_amount

PI = "pi_123"


def _tx(**overrides):
    values = dict(id=1, session_id="cs_1", payment_intent_id=PI, order_id=7, status="COMPLETED", amount=Decimal("110.00"),
                  currency="USD", base_amount=Decimal("100.00"), base_currency="EUR", exchange_rate=Decimal("1.1"))
    values.update(overrides)
    return SimpleNamespace(**values)


class _Sessions:
    def __init__(self, tx):
        self.tx = tx

    def get_by_payment_intent(self, payment_intent_id):
        return self.tx if self.tx and self.tx.payment_intent_id == payment_intent_id else None

    def get_by_order_id(self, order_id):
        return self.tx if self.tx and self.tx.order_id == order_id else None


def _gateway(tx, seen, status=200):
    def handler(request: httpx.Request) -> httpx.Response:
        seen.update(headers=dict(request.headers), form=parse_qs(request.content.decode()), url=str(request.url))
        return httpx.Response(status, json={"id": "re_1"} if status == 200 else {"error": {"message": "nope"}})

    client = StripeClient("sk_test_" + "a" * 30, transport=httpx.MockTransport(handler))
    return StripeRefundGateway(client, _Sessions(tx))


def test_a_partial_refund_is_converted_to_minor_units_of_the_charged_currency():
    seen = {}
    result = _gateway(_tx(), seen).refund(PI, 20.0, idempotency_key="zenshop-return-5")
    assert result.success and result.transaction_id == "re_1"
    assert seen["form"]["payment_intent"] == [PI] and seen["form"]["amount"] == ["2200"]
    assert seen["headers"]["idempotency-key"] == "zenshop-return-5"


def test_the_whole_payment_is_refunded_for_exactly_what_was_charged_and_no_amount_means_everything_left():
    assert charged_amount(_tx(exchange_rate=Decimal("1.0999999")), Decimal("100")) == Decimal("110.00")
    seen = {}
    assert _gateway(_tx(), seen).refund(PI, None).success
    assert "amount" not in seen["form"]


def test_zero_decimal_currencies_are_not_multiplied():
    seen = {}
    tx = _tx(currency="JPY", amount=Decimal("16500"), exchange_rate=Decimal("165"))
    assert _gateway(tx, seen).refund(PI, 10.0).success
    assert seen["form"]["amount"] == ["1650"]


def test_stripe_errors_become_a_failed_result():
    result = _gateway(_tx(), {}, status=400).refund(PI, 20.0)
    assert not result.success and result.error_message


def test_only_a_completed_stripe_payment_of_the_order_is_found_and_simulations_move_no_money():
    assert _gateway(_tx(), {}).transaction_for_order(7) == PI
    assert _gateway(_tx(), {}).transaction_for_order(8) is None
    assert _gateway(_tx(status="PAID"), {}).transaction_for_order(7) is None
    assert not _gateway(None, {}).refund(PI, 1.0).success
    seen = {}
    assert _gateway(_tx(payment_intent_id="sim_pi_x"), seen).refund("sim_pi_x", 1.0).success and not seen
