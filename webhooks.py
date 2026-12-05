"""Signed Stripe webhooks: settle paid Checkout Sessions exactly like the browser confirmation does.

An event is only a notification: the object it carries is a snapshot taken when the event was created
(Stripe resends it unchanged on retries, possibly days later, after a refund or a dispute) and anyone
holding a leaked signing secret could forge it. Before money turns into an order, the Checkout Session
or PaymentIntent is read again from the Stripe API and that version is reconciled.
"""

from collections import OrderedDict
import logging
import threading
import time
from typing import Any, Callable, Dict, Optional

from app.plugins.stripe.client import WEBHOOK_TOLERANCE_SECONDS, StripeAPIError, StripeClient, sanitize_stripe_error
from app.plugins.stripe.errors import StripeCheckoutError
from app.plugins.stripe.methods import method_label, paid_method_type
from app.plugins.stripe.finalizer import STATUS_FAILED, TERMINAL_NON_COMPLETABLE_STATUSES, StripeOrderFinalizer
from app.plugins.stripe.reconciliation import is_payment_authorized, verify_paid_intent, verify_paid_session
from app.plugins.stripe.repository import StripeSessionRepository
from app.schemas.user import UserInternal

logger = logging.getLogger(__name__)

PAID_EVENTS = ("checkout.session.completed", "checkout.session.async_payment_succeeded")
EXPIRED_EVENT = "checkout.session.expired"
FAILED_EVENT = "checkout.session.async_payment_failed"
INTENT_SUCCEEDED = "payment_intent.succeeded"  # wallet payments (Google Pay) charged without a Checkout Session
CHARGE_REFUNDED = "charge.refunded"            # refunds issued outside the checkout (e.g. the Stripe Dashboard)
DISPUTE_CREATED = "charge.dispute.created"     # chargebacks: the money is withdrawn from the balance
MAX_PROCESSED_EVENTS = 10_000
ORPHAN_INTENT_GRACE_SECONDS = 600  # a wallet request saves its record within seconds of the charge

_PROCESSED_EVENTS: "OrderedDict[str, float]" = OrderedDict()
_PROCESSED_EVENTS_LOCK = threading.Lock()


def _prune_stale_events(now: float) -> None:
    cutoff = now - WEBHOOK_TOLERANCE_SECONDS
    while _PROCESSED_EVENTS:
        oldest_id, oldest_ts = next(iter(_PROCESSED_EVENTS.items()))
        if oldest_ts >= cutoff:
            break
        _PROCESSED_EVENTS.pop(oldest_id, None)


def _is_duplicate_event(event_id: str, now: float) -> bool:
    """Return True if ``event_id`` was already processed within the webhook tolerance window."""
    if not event_id:
        return False
    with _PROCESSED_EVENTS_LOCK:
        _prune_stale_events(now)
        return event_id in _PROCESSED_EVENTS


def _mark_event_processed(event_id: str, now: float) -> None:
    """Record ``event_id`` as processed after handling completes (bounded to prevent memory exhaustion)."""
    if not event_id:
        return
    with _PROCESSED_EVENTS_LOCK:
        _prune_stale_events(now)
        if event_id in _PROCESSED_EVENTS:
            _PROCESSED_EVENTS.move_to_end(event_id)
        elif len(_PROCESSED_EVENTS) >= MAX_PROCESSED_EVENTS:
            _PROCESSED_EVENTS.popitem(last=False)
        _PROCESSED_EVENTS[event_id] = now


def _is_zenshop_wallet_intent(intent: Dict[str, Any]) -> bool:
    """A wallet PaymentIntent created by this plugin (it always sets both metadata keys).

    The Stripe account may be shared with other applications: only ZenShop's own intents are ever
    refunded or cancelled as orphans.
    """
    metadata = intent.get("metadata") or {}
    return bool(metadata.get("wallet")) and bool(str(metadata.get("zenshop_user_id") or "").strip())


class StripeWebhookHandler:
    def __init__(
        self,
        client: StripeClient,
        sessions: StripeSessionRepository,
        finalizer: StripeOrderFinalizer,
        user_loader: Callable[[int], Optional[UserInternal]],
        notify_failure: Optional[Callable[[UserInternal, Any], None]] = None,
    ):
        self._client = client
        self._sessions = sessions
        self._finalizer = finalizer
        self._user_loader = user_loader
        self._notify_failure = notify_failure

    def handle(self, payload: bytes, signature_header: str) -> Dict[str, Any]:
        """Verify the signature (raises ``StripeSignatureError``), then settle idempotently."""
        event = self._client.construct_event(payload, signature_header)
        event_type = event.get("type", "")
        expected_livemode = self._client.environment == "live"
        event_livemode = event.get("livemode")
        if (expected_livemode and event_livemode is not True) or (not expected_livemode and event_livemode is True):
            logger.warning(
                "Stripe webhook rejected: livemode=%s does not match client environment=%s",
                event_livemode, self._client.environment,
            )
            return {"status": "ignored", "event_type": event_type}
        event_id = str(event.get("id") or "")
        if _is_duplicate_event(event_id, time.time()):
            return {"status": "duplicate", "event_type": event_type}
        session = ((event.get("data") or {}).get("object")) or {}
        handled = True
        if event_type in PAID_EVENTS:
            handled = self._settle(session, event_type)
        elif event_type == EXPIRED_EVENT:
            self._expire(session)
        elif event_type == FAILED_EVENT:
            self._fail(session)
        elif event_type == INTENT_SUCCEEDED:
            handled = self._settle_intent(session)
        elif event_type == CHARGE_REFUNDED:
            handled = self._refunded(session)
        elif event_type == DISPUTE_CREATED:
            handled = self._disputed(session)
        if handled:
            _mark_event_processed(event_id, time.time())
            return {"status": "success", "event_type": event_type}
        return {"status": "retry", "event_type": event_type}

    def _settle(self, session: Dict[str, Any], event_type: str = "") -> bool:
        tx = self._sessions.get_by_session_id(str(session.get("id") or ""))
        if tx is None:
            logger.warning("Stripe webhook for unknown checkout session %s", session.get("id"))
            return True
        if tx.order_id or tx.status in TERMINAL_NON_COMPLETABLE_STATUSES:
            return True  # already settled or terminal (refunded/expired)
        paid = session.get("payment_status") == "paid"
        if not paid and event_type != PAID_EVENTS[0]:
            return True  # async methods (e.g. SEPA) settle on async_payment_succeeded
        current = self._current("checkout session", tx.session_id, self._client.retrieve_checkout_session)
        if current is None:
            return False  # Stripe unreachable: never settle on the event snapshot, let Stripe retry
        if not paid and not is_payment_authorized(current):
            return True  # a delayed method: async_payment_succeeded settles it
        try:
            payment_intent = verify_paid_session(current, tx, expected_livemode=self._client.environment == "live")
        except StripeCheckoutError:
            # The event says paid, Stripe's current session does not settle the snapshot (amount, currency,
            # owner, refund, dispute or not paid at all): money may be held with no order and no refund.
            logger.critical("Stripe session %s was notified as paid but does not reconcile with the snapshot: no order created. Manual review required.", tx.session_id)
            return True
        tx = self._finalizer.record_payment(tx, payment_intent, **({"authorized": True} if is_payment_authorized(current) else {}))
        self._finalizer.note_payment_method(tx, method_label(paid_method_type(current)))
        user = self._user_loader(tx.user_id) if tx.user_id else None
        if user is None:
            logger.error("Stripe session %s paid but its owner cannot be resolved; order left for manual review.", tx.session_id)
            return False
        try:
            self._finalizer.finalize_paid_session(tx, user)
            return True
        except StripeCheckoutError:
            logger.error("Stripe session %s paid but the order could not be created yet.", tx.session_id)
            return tx.status in TERMINAL_NON_COMPLETABLE_STATUSES

    def _settle_intent(self, intent: Dict[str, Any]) -> bool:
        """A wallet PaymentIntent succeeded (e.g. after 3-D Secure, even if the browser never came back)."""
        intent_id = str(intent.get("id") or "")
        tx = self._sessions.get_by_session_id(intent_id)
        if tx is None:
            if _is_zenshop_wallet_intent(intent):
                intent = self._current("PaymentIntent", intent_id, self._client.retrieve_payment_intent)
                if intent is None:
                    return False
                if not _is_zenshop_wallet_intent(intent):
                    return True  # Stripe's own copy says it is not ours: never refund it
                created = intent.get("created")
                if not isinstance(created, int) or time.time() - created < ORPHAN_INTENT_GRACE_SECONDS:
                    return False  # the wallet request may still be saving its record: let Stripe retry later
                # A wallet charge whose record was never saved: nobody can ever get an order for it.
                logger.error("Stripe wallet PaymentIntent %s succeeded without a ZenShop record; refunding.", intent.get("id"))
                from app.plugins.stripe.wallet import release_orphan_intent
                release_orphan_intent(self._client, intent)
            return True  # a Checkout Session's intent (settled by checkout.session.* events) or not ZenShop's
        if tx.order_id or tx.status in TERMINAL_NON_COMPLETABLE_STATUSES:
            return True  # already settled or terminal
        current = self._current("PaymentIntent", tx.session_id, self._client.retrieve_payment_intent)
        if current is None:
            return False
        try:
            payment_intent = verify_paid_intent(current, tx, expected_livemode=self._client.environment == "live")
        except StripeCheckoutError:
            logger.critical("Stripe PaymentIntent %s was notified as succeeded but does not reconcile with the snapshot: no order created. Manual review required.", tx.session_id)
            return True
        tx = self._finalizer.record_payment(tx, payment_intent)
        user = self._user_loader(tx.user_id) if tx.user_id else None
        if user is None:
            logger.error("Stripe PaymentIntent %s paid but its owner cannot be resolved; order left for manual review.", tx.session_id)
            return False
        try:
            self._finalizer.finalize_paid_session(tx, user)
            return True
        except StripeCheckoutError:
            logger.error("Stripe PaymentIntent %s paid but the order could not be created yet.", tx.session_id)
            return tx.status in TERMINAL_NON_COMPLETABLE_STATUSES

    def _current(self, kind: str, object_id: str, retrieve: Callable[[str], Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        """The object as Stripe holds it now (charge expanded); None when the API cannot be reached."""
        try:
            current = retrieve(object_id)
        except StripeAPIError as exc:
            logger.error(
                "Stripe webhook: %s %s lookup failed (status: %s, details: %s); Stripe will retry.",
                kind, object_id, exc.status_code, sanitize_stripe_error(exc.details),
            )
            return None
        return current if isinstance(current, dict) else None

    def _expire(self, session: Dict[str, Any]) -> None:
        tx = self._sessions.get_by_session_id(str(session.get("id") or ""))
        if tx is not None:
            tx = self._sessions.lock(tx)
            if tx.status == "CREATED":
                tx.status = "EXPIRED"
                tx.shipping_info = {}
                tx.customer_notes = None
            self._sessions.commit()

    def _fail(self, session: Dict[str, Any]) -> None:
        """A delayed payment was refused: nothing was taken, so the session can never become an order."""
        tx = self._sessions.get_by_session_id(str(session.get("id") or ""))
        if tx is None:
            return
        tx = self._sessions.lock(tx)
        if tx.status == "CREATED" and not tx.order_id:
            tx.status = STATUS_FAILED
            tx.shipping_info = {}
            tx.customer_notes = None
            logger.warning("Stripe session %s: the delayed payment failed.", tx.session_id)
            self._sessions.commit()
            self._tell_customer(tx)
            return
        self._sessions.commit()

    def _tell_customer(self, tx: Any) -> None:
        """Once, on the transition to FAILED; a mail problem must never make Stripe retry the event."""
        user = self._user_loader(tx.user_id) if tx.user_id else None
        if user is None or self._notify_failure is None:
            return
        try:
            self._notify_failure(user, tx)
        except Exception:
            logger.warning("Stripe session %s: the payment-failed email could not be sent.", tx.session_id, exc_info=True)

    def _session_of_charge(self, obj: Dict[str, Any]) -> Optional[Any]:
        payment_intent = obj.get("payment_intent")
        if isinstance(payment_intent, dict):
            payment_intent = payment_intent.get("id")
        if not isinstance(payment_intent, str) or not payment_intent.startswith("pi_"):
            return None
        return self._sessions.get_by_payment_intent(payment_intent)

    def _refunded(self, charge: Dict[str, Any]) -> bool:
        """A refund made outside the checkout: applied from Stripe's current charge, never the event snapshot."""
        charge_id = str(charge.get("id") or "")
        if not charge_id.startswith(("ch_", "py_")) or self._session_of_charge(charge) is None:
            return True  # not a charge of a ZenShop session
        current = self._current("charge", charge_id, self._client.retrieve_charge)
        if current is None:
            return False
        tx = self._session_of_charge(current)
        if tx is None or tx.status == "REFUNDED":
            return True
        if current.get("refunded") is not True and not (current.get("amount_refunded") or 0) > 0:
            logger.warning("Stripe charge.refunded for %s, but Stripe reports no refund on it: ignored.", charge_id)
            return True
        self._finalizer.payment_refunded(tx, fully=current.get("refunded") is True)
        return True

    def _disputed(self, dispute: Dict[str, Any]) -> bool:
        """A chargeback: applied only once Stripe confirms the dispute exists and which payment it concerns."""
        dispute_id = str(dispute.get("id") or "")
        if not dispute_id.startswith(("dp_", "du_")) or self._session_of_charge(dispute) is None:
            return True  # not a dispute on a ZenShop session
        current = self._current("dispute", dispute_id, self._client.retrieve_dispute)
        if current is None:
            return False
        tx = self._session_of_charge(current)
        if tx is not None:
            self._finalizer.payment_disputed(tx)
        return True
