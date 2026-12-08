"""Capture of authorized Stripe payments when the order ships, release when it is cancelled.

Core contract ``CapturableGateway``: with "capture on shipment" the card is only authorized at checkout (manual
capture). Both calls are idempotent: Stripe is asked again for the PaymentIntent when it refuses, so a capture that
already happened (or an authorization that already lapsed) is told apart from a real failure.
"""

import logging
from typing import Any, Optional

from app.core.payment import CapturableGateway, PaymentResult
from app.plugins.stripe.client import StripeAPIError, StripeClient
from app.plugins.stripe.finalizer import SIMULATED_PAYMENT_PREFIX, STATUS_AUTHORIZED, STATUS_COMPLETED, STATUS_VOIDED
from app.plugins.stripe.repository import StripeSessionRepository

logger = logging.getLogger(__name__)

_UNKNOWN = "This Stripe payment is not waiting for a capture."
_UNAVAILABLE = "Stripe could not be reached to confirm the payment. Try again."


class StripeCaptureGateway(CapturableGateway):
    def __init__(self, client: StripeClient, sessions: StripeSessionRepository):
        self._client = client
        self._sessions = sessions

    def pending_capture_for_order(self, order_id: int) -> Optional[str]:
        tx = self._sessions.get_by_order_id(order_id)
        return tx.payment_intent_id if tx is not None and tx.status == STATUS_AUTHORIZED and tx.payment_intent_id else None

    def capture(self, transaction_id: str, idempotency_key: Optional[str] = None) -> PaymentResult:
        tx = self._session_of(transaction_id)
        if tx is None:
            return PaymentResult(success=False, error_message=_UNKNOWN)
        if transaction_id.startswith(SIMULATED_PAYMENT_PREFIX):
            return self._settled(tx, STATUS_COMPLETED, transaction_id)
        try:
            intent = self._client.capture_payment_intent(transaction_id, idempotency_key=idempotency_key)
        except StripeAPIError as exc:
            current = self._current(transaction_id)
            if current is not None and current.get("status") == "succeeded":
                return self._settled(tx, STATUS_COMPLETED, transaction_id)  # already captured: nothing left to do
            logger.error("Stripe capture of %s failed: %s", transaction_id, exc)
            return PaymentResult(success=False, error_message=self._reason(exc, current))
        if intent.get("status") != "succeeded":
            return PaymentResult(success=False, error_message=f"Stripe left the payment {intent.get('status') or 'unconfirmed'}.")
        return self._settled(tx, STATUS_COMPLETED, transaction_id)

    def void(self, transaction_id: str, idempotency_key: Optional[str] = None) -> PaymentResult:
        tx = self._session_of(transaction_id)
        if tx is None:
            return PaymentResult(success=False, error_message=_UNKNOWN)
        if transaction_id.startswith(SIMULATED_PAYMENT_PREFIX):
            return self._settled(tx, STATUS_VOIDED, transaction_id)
        try:
            self._client.cancel_payment_intent(transaction_id, idempotency_key=idempotency_key)
        except StripeAPIError as exc:
            current = self._current(transaction_id)
            if current is not None and current.get("status") == "canceled":
                return self._settled(tx, STATUS_VOIDED, transaction_id)  # released already, or the authorization lapsed
            logger.error("Stripe release of %s failed: %s", transaction_id, exc)
            return PaymentResult(success=False, error_message=self._reason(exc, current))
        return self._settled(tx, STATUS_VOIDED, transaction_id)

    def _session_of(self, payment_intent_id: str) -> Optional[Any]:
        tx = self._sessions.get_by_payment_intent(payment_intent_id)
        return tx if tx is not None and tx.payment_intent_id == payment_intent_id and tx.status == STATUS_AUTHORIZED else None

    def _current(self, payment_intent_id: str) -> Optional[dict]:
        try:
            return self._client.retrieve_payment_intent(payment_intent_id)
        except StripeAPIError:
            return None

    @staticmethod
    def _reason(exc: StripeAPIError, current: Optional[dict]) -> str:
        if current is None:
            return _UNAVAILABLE
        if current.get("status") == "canceled":
            return "The authorization expired or was canceled: the customer has to pay again."
        return str(exc)

    def _settled(self, tx: Any, status: str, transaction_id: str) -> PaymentResult:
        tx = self._sessions.lock(tx)
        tx.status = status
        self._sessions.commit()
        return PaymentResult(success=True, transaction_id=transaction_id)
