"""Stripe Checkout sessions: immutable snapshot of what is charged and of the order to create."""

from sqlalchemy import JSON, Column, DateTime, ForeignKey, Integer, Numeric, String, Text
from sqlalchemy.orm import backref, relationship

from app.core.utils import utc_now
from app.db.base import Base


class StripeCheckoutSessionORM(Base):
    __tablename__ = "stripe_checkout_sessions"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    session_id = Column(String(255), unique=True, nullable=False, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    # What Stripe charges (customer presentment currency) ...
    amount = Column(Numeric(12, 2), nullable=False)
    currency = Column(String(3), nullable=False)
    # ... and the authoritative store-currency total it was converted from.
    base_amount = Column(Numeric(12, 2), nullable=False)
    base_currency = Column(String(3), nullable=False)
    exchange_rate = Column(Numeric(18, 8), nullable=False, default=1.0)
    payment_method = Column(String(50), nullable=False, default="Stripe")  # "Stripe" / "Google Pay (Stripe)"
    status = Column(String(30), nullable=False, default="CREATED")  # CREATED, PAID, COMPLETED, EXPIRED, REFUND_PENDING, REFUNDED, DISPUTED
    cart_items = Column(JSON, nullable=False, default=list)
    shipping_info = Column(JSON, nullable=True, default=dict)
    discount_codes = Column(JSON, nullable=True, default=list)
    customer_notes = Column(Text, nullable=True)
    payment_intent_id = Column(String(255), nullable=True, index=True)
    order_id = Column(Integer, ForeignKey("orders.id", ondelete="SET NULL"), nullable=True, index=True)
    created_at = Column(DateTime, nullable=False, default=utc_now)
    updated_at = Column(DateTime, nullable=False, default=utc_now, onupdate=utc_now)

    # passive_deletes: deleting a user is left to ON DELETE CASCADE. Without it SQLAlchemy sets user_id to
    # NULL on these NOT NULL rows and the deletion of any customer who ever started a checkout fails.
    user = relationship("UserORM", backref=backref("stripe_checkout_sessions", passive_deletes=True))
    order = relationship("OrderORM", backref="stripe_checkout_sessions")
