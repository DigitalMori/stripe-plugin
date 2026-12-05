"""Refunds of Stripe payments (core contract ``OrderRefundGateway``, used by order returns).

The refund amount arrives in the store currency; Stripe holds the payment in the currency the customer was
charged in, so it is converted with the rate frozen on the session. The idempotency key of the return makes a
retry of the same refund return the first one instead of refunding twice.
"""

import logging
from decimal import Decimal
from typing import Any, Optional

from app.core.payment import OrderRefundGateway, PaymentResult
from app.plugins.stripe.client import StripeAPIError, StripeClient, stripe_unit_amount
from app.plugins.stripe.finalizer import SIMULATED_PAYMENT_PREFIX, STATUS_COMPLETED
from app.plugins.stripe.repository import StripeSessionRepository

logger = logging.getLogger(__name__)

_NOT_REFUNDABLE = "This Stripe payment can no longer be refunded."


def charged_amount(tx: Any, base_amount: Decimal) -> Decimal:
    """``base_amount`` (store currency) in the currency ``tx`` was charged in; the whole payment is exact."""
    if base_amount == Decimal(str(tx.base_amount)):
        return Decimal(str(tx.amount))
    return base_amount * Decimal(str(tx.exchange_rate or 1))


class StripeRefundGateway(OrderRefundGateway):
    def __init__(self, client: StripeClient, sessions: StripeSessionRepository):
        self._client = client
        self._sessions = sessions

    def transaction_for_order(self, order_id: int) -> Optional[str]:
        tx = self._sessions.get_by_order_id(order_id)
        return tx.payment_intent_id if tx is not None and tx.status == STATUS_COMPLETED and tx.payment_intent_id else None

    def refund(
        self, transaction_id: str, amount: Optional[float] = None, idempotency_key: Optional[str] = None,
    ) -> PaymentResult:
        tx = self._sessions.get_by_payment_intent(transaction_id)
        if tx is None or tx.payment_intent_id != transaction_id:
            return PaymentResult(success=False, error_message=_NOT_REFUNDABLE)
        if transaction_id.startswith(SIMULATED_PAYMENT_PREFIX):
            return PaymentResult(success=True, transaction_id=f"sim_re_{idempotency_key or transaction_id}")
        units = None
        if amount is not None:
            units = stripe_unit_amount(charged_amount(tx, Decimal(str(amount))), tx.currency)
            if units <= 0:
                return PaymentResult(success=False, error_message="The refund amount is too small.")
        try:
            refund = self._client.create_refund(transaction_id, units, idempotency_key=idempotency_key)
        except StripeAPIError as exc:
            logger.error("Stripe refund of %s failed: %s", transaction_id, exc)
            return PaymentResult(success=False, error_message=str(exc))
        return PaymentResult(success=True, transaction_id=str(refund.get("id") or ""), raw_response=refund)
