"""Persistence of Stripe checkout sessions (the plugin owns its table)."""

from datetime import datetime
from typing import Optional

from sqlalchemy.orm import Session

from app.plugins.stripe.models import StripeCheckoutSessionORM


class StripeSessionRepository:
    def __init__(self, db: Session):
        self.db = db

    def get_by_session_id(self, session_id: str) -> Optional[StripeCheckoutSessionORM]:
        return self.db.query(StripeCheckoutSessionORM).filter(StripeCheckoutSessionORM.session_id == session_id).first()

    def lock(self, tx: StripeCheckoutSessionORM) -> StripeCheckoutSessionORM:
        """Re-read the session under a row lock (SELECT ... FOR UPDATE) until the next commit."""
        return (
            self.db.query(StripeCheckoutSessionORM)
            .filter(StripeCheckoutSessionORM.id == tx.id)
            .with_for_update()
            .populate_existing()
            .one()
        )

    def redact_stale_pii(self, cutoff: datetime) -> int:
        """Anonymize PII on abandoned/expired checkout sessions older than ``cutoff``."""
        updated = (
            self.db.query(StripeCheckoutSessionORM)
            .filter(
                StripeCheckoutSessionORM.status.in_(("CREATED", "EXPIRED")),
                StripeCheckoutSessionORM.created_at < cutoff,
            )
            .update({"shipping_info": {}, "customer_notes": None}, synchronize_session=False)
        )
        return int(updated or 0)

    def add(self, tx: StripeCheckoutSessionORM) -> StripeCheckoutSessionORM:
        self.db.add(tx)
        return tx

    def commit(self) -> None:
        self.db.commit()

    def rollback(self) -> None:
        self.db.rollback()
