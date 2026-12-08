"""Persistence of Stripe checkout sessions (the plugin owns its table)."""

import logging
import threading
import time
from datetime import datetime, timedelta
from typing import Callable, List, Optional

from sqlalchemy.orm import Session

from app.core.utils import utc_now
from app.plugins.stripe.models import StripeCheckoutSessionORM

logger = logging.getLogger(__name__)

# Checkout Sessions expire within 24 hours: past this, an unpaid snapshot only holds PII, and a settled
# one duplicates what its order already stores. PAID / REFUND_PENDING keep it: they still need recovery.
PII_RETENTION = timedelta(days=30)
REDACTABLE_STATUSES = ("CREATED", "EXPIRED", "COMPLETED", "REFUNDED", "VOIDED")
# Disputed sessions keep their data for the dispute itself, then are redacted like the others.
DISPUTE_PII_RETENTION = timedelta(days=180)
LATE_REDACTABLE_STATUSES = ("DISPUTED",)
UNSETTLED_PAID_STATUSES = ("PAID", "REFUND_PENDING")
PII_REDACTION_INTERVAL_SECONDS = 3600
_last_redaction = 0.0
_redaction_lock = threading.Lock()


class StripeSessionRepository:
    def __init__(self, db: Session):
        self.db = db

    def get_by_session_id(self, session_id: str) -> Optional[StripeCheckoutSessionORM]:
        return self.db.query(StripeCheckoutSessionORM).filter(StripeCheckoutSessionORM.session_id == session_id).first()

    def get_by_payment_intent(self, payment_intent_id: str) -> Optional[StripeCheckoutSessionORM]:
        """The session settled by ``payment_intent_id`` (wallet sessions use the PaymentIntent as session id)."""
        if not payment_intent_id:
            return None
        return (
            self.db.query(StripeCheckoutSessionORM)
            .filter(StripeCheckoutSessionORM.payment_intent_id == payment_intent_id)
            .first()
        ) or self.get_by_session_id(payment_intent_id)

    def get_by_order_id(self, order_id: int) -> Optional[StripeCheckoutSessionORM]:
        """The session that paid ``order_id`` (None for an order paid another way)."""
        return (
            self.db.query(StripeCheckoutSessionORM)
            .filter(StripeCheckoutSessionORM.order_id == order_id)
            .order_by(StripeCheckoutSessionORM.id.desc())
            .first()
        )

    def lock(self, tx: StripeCheckoutSessionORM) -> StripeCheckoutSessionORM:
        """Re-read the session under a row lock (SELECT ... FOR UPDATE) until the next commit."""
        return (
            self.db.query(StripeCheckoutSessionORM)
            .filter(StripeCheckoutSessionORM.id == tx.id)
            .with_for_update()
            .populate_existing()
            .one()
        )

    def redact_stale_pii(self, cutoff: datetime, dispute_cutoff: Optional[datetime] = None) -> int:
        """Anonymize PII on unpaid or settled sessions older than ``cutoff`` (disputed: ``dispute_cutoff``)."""
        updated = (
            self.db.query(StripeCheckoutSessionORM)
            .filter(
                StripeCheckoutSessionORM.status.in_(REDACTABLE_STATUSES),
                StripeCheckoutSessionORM.created_at < cutoff,
            )
            .update({"shipping_info": {}, "customer_notes": None}, synchronize_session=False)
        )
        if dispute_cutoff is not None:
            updated = (updated or 0) + (
                self.db.query(StripeCheckoutSessionORM)
                .filter(
                    StripeCheckoutSessionORM.status.in_(LATE_REDACTABLE_STATUSES),
                    StripeCheckoutSessionORM.created_at < dispute_cutoff,
                )
                .update({"shipping_info": {}, "customer_notes": None}, synchronize_session=False)
            )
        return int(updated or 0)

    def unsettled(self) -> List[StripeCheckoutSessionORM]:
        """Every session whose money was taken but that has neither an order nor a refund."""
        return self.db.query(StripeCheckoutSessionORM).filter(StripeCheckoutSessionORM.status.in_(UNSETTLED_PAID_STATUSES)).all()

    def awaiting_capture(self) -> List[StripeCheckoutSessionORM]:
        """Sessions whose card is only authorized: their order must still ship (capture) or be cancelled (release)."""
        return self.db.query(StripeCheckoutSessionORM).filter(StripeCheckoutSessionORM.status == "AUTHORIZED").all()

    def in_progress(self, max_age_seconds: int = 3660) -> List[StripeCheckoutSessionORM]:
        """Sessions started recently and not finished: the customer may be paying right now."""
        since = utc_now() - timedelta(seconds=max_age_seconds)
        return (
            self.db.query(StripeCheckoutSessionORM)
            .filter(StripeCheckoutSessionORM.status == "CREATED", StripeCheckoutSessionORM.created_at >= since)
            .all()
        )

    def unsettled_of_user(self, user_id: int) -> List[StripeCheckoutSessionORM]:
        """Sessions of ``user_id`` whose money was taken but that have neither an order nor a refund."""
        return (
            self.db.query(StripeCheckoutSessionORM)
            .filter(
                StripeCheckoutSessionORM.user_id == user_id,
                StripeCheckoutSessionORM.status.in_(UNSETTLED_PAID_STATUSES),
            )
            .all()
        )

    def delete_of_user(self, user_id: int) -> int:
        """Remove the sessions of a deleted user that the database did not cascade (SQLite without FKs).

        A captured payment still waiting for its order or refund is reported: once the account is gone
        nobody can complete it, so it needs a manual refund.
        """
        query = self.db.query(StripeCheckoutSessionORM).filter(StripeCheckoutSessionORM.user_id == user_id)
        for tx in query.filter(StripeCheckoutSessionORM.status.in_(UNSETTLED_PAID_STATUSES)):
            logger.critical(
                "Deleted user %s had Stripe session %s (%s, PaymentIntent %s) paid but not settled. Manual refund required.",
                user_id, tx.session_id, tx.status, tx.payment_intent_id,
            )
        return int(query.delete(synchronize_session=False) or 0)

    def add(self, tx: StripeCheckoutSessionORM) -> StripeCheckoutSessionORM:
        self.db.add(tx)
        return tx

    def commit(self) -> None:
        self.db.commit()

    def rollback(self) -> None:
        self.db.rollback()


def redact_stale_pii_periodically(
    repo: StripeSessionRepository, clock: Callable[[], float] = time.monotonic,
) -> int:
    """Run ``redact_stale_pii`` at most once per interval per process (no scheduler in the core).

    Never fails the caller: a redaction error is logged and rolled back.
    """
    global _last_redaction
    now = clock()
    with _redaction_lock:
        if _last_redaction and now - _last_redaction < PII_REDACTION_INTERVAL_SECONDS:
            return 0
        _last_redaction = now
    try:
        count = repo.redact_stale_pii(utc_now() - PII_RETENTION, utc_now() - DISPUTE_PII_RETENTION)
        repo.commit()
        return count
    except Exception as exc:  # pragma: no cover - defensive
        logger.error("Stripe PII redaction failed: %s", exc)
        repo.rollback()
        return 0
