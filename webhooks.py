"""Signed Stripe webhooks: settle paid Checkout Sessions exactly like the browser confirmation does."""

import logging
import threading
import time
from typing import Any, Callable, Dict, Optional

from app.plugins.stripe.client import WEBHOOK_TOLERANCE_SECONDS, StripeClient
from app.plugins.stripe.errors import StripeCheckoutError
from app.plugins.stripe.finalizer import StripeOrderFinalizer
from app.plugins.stripe.reconciliation import verify_paid_intent, verify_paid_session
from app.plugins.stripe.repository import StripeSessionRepository
from app.schemas.user import UserInternal

logger = logging.getLogger(__name__)

PAID_EVENTS = ("checkout.session.completed", "checkout.session.async_payment_succeeded")
EXPIRED_EVENT = "checkout.session.expired"
INTENT_SUCCEEDED = "payment_intent.succeeded"  # wallet payments (Google Pay) charged without a Checkout Session

_PROCESSED_EVENTS: Dict[str, float] = {}
_PROCESSED_EVENTS_LOCK = threading.Lock()


def _is_duplicate_event(event_id: str, now: float) -> bool:
    """Return True if ``event_id`` was already processed within the webhook tolerance window."""
    if not event_id:
        return False
    cutoff = now - WEBHOOK_TOLERANCE_SECONDS
    with _PROCESSED_EVENTS_LOCK:
        stale = [eid for eid, ts in _PROCESSED_EVENTS.items() if ts < cutoff]
        for eid in stale:
            del _PROCESSED_EVENTS[eid]
        if event_id in _PROCESSED_EVENTS:
            return True
        _PROCESSED_EVENTS[event_id] = now
        return False


class StripeWebhookHandler:
    def __init__(
        self,
        client: StripeClient,
        sessions: StripeSessionRepository,
        finalizer: StripeOrderFinalizer,
        user_loader: Callable[[int], Optional[UserInternal]],
    ):
        self._client = client
        self._sessions = sessions
        self._finalizer = finalizer
        self._user_loader = user_loader

    def handle(self, payload: bytes, signature_header: str) -> Dict[str, Any]:
        """Verify the signature (raises ``StripeSignatureError``), then settle idempotently."""
        event = self._client.construct_event(payload, signature_header)
        event_type = event.get("type", "")
        expected_livemode = self._client.environment == "live"
        if "livemode" in event and bool(event["livemode"]) != expected_livemode:
            logger.warning(
                "Stripe webhook rejected: livemode=%s does not match client environment=%s",
                event.get("livemode"), self._client.environment,
            )
            return {"status": "ignored", "event_type": event_type}
        event_id = str(event.get("id") or "")
        if _is_duplicate_event(event_id, time.time()):
            return {"status": "duplicate", "event_type": event_type}
        session = ((event.get("data") or {}).get("object")) or {}
        if event_type in PAID_EVENTS:
            self._settle(session)
        elif event_type == EXPIRED_EVENT:
            self._expire(session)
        elif event_type == INTENT_SUCCEEDED:
            self._settle_intent(session)
        return {"status": "success", "event_type": event_type}

    def _settle(self, session: Dict[str, Any]) -> None:
        tx = self._sessions.get_by_session_id(str(session.get("id") or ""))
        if tx is None:
            logger.warning("Stripe webhook for unknown checkout session %s", session.get("id"))
            return
        if tx.order_id:
            return  # already settled
        if session.get("payment_status") != "paid":
            return  # async methods (e.g. SEPA) settle on async_payment_succeeded
        try:
            payment_intent = verify_paid_session(session, tx)
        except StripeCheckoutError:
            logger.error("Stripe webhook rejected for session %s: payment does not match the snapshot.", tx.session_id)
            return
        tx = self._finalizer.record_payment(tx, payment_intent)
        user = self._user_loader(tx.user_id) if tx.user_id else None
        if user is None:
            logger.error("Stripe session %s paid but its owner cannot be resolved; order left for manual review.", tx.session_id)
            return
        try:
            self._finalizer.finalize_paid_session(tx, user)
        except StripeCheckoutError:
            logger.error("Stripe session %s paid but the order could not be created yet.", tx.session_id)

    def _settle_intent(self, intent: Dict[str, Any]) -> None:
        """A wallet PaymentIntent succeeded (e.g. after 3-D Secure, even if the browser never came back)."""
        tx = self._sessions.get_by_session_id(str(intent.get("id") or ""))
        if tx is None or tx.order_id:
            return  # a Checkout Session's intent (settled by its session events) or already settled
        try:
            payment_intent = verify_paid_intent(intent, tx)
        except StripeCheckoutError:
            logger.error("Stripe webhook rejected for PaymentIntent %s: payment does not match the snapshot.", tx.session_id)
            return
        tx = self._finalizer.record_payment(tx, payment_intent)
        user = self._user_loader(tx.user_id) if tx.user_id else None
        if user is None:
            logger.error("Stripe PaymentIntent %s paid but its owner cannot be resolved; order left for manual review.", tx.session_id)
            return
        try:
            self._finalizer.finalize_paid_session(tx, user)
        except StripeCheckoutError:
            logger.error("Stripe PaymentIntent %s paid but the order could not be created yet.", tx.session_id)

    def _expire(self, session: Dict[str, Any]) -> None:
        tx = self._sessions.get_by_session_id(str(session.get("id") or ""))
        if tx is not None and tx.status == "CREATED":
            tx.status = "EXPIRED"
            self._sessions.commit()
