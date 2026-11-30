"""Turns a paid Stripe Checkout Session into exactly one ZenShop order (shared by confirm and webhook).

Invariants (same as PayPal):
- the session row is locked while the order is created and an existing order (linked to the session
  or carrying the same PaymentIntent as payment reference) is reused, so a webhook racing the
  browser confirmation never creates a second order;
- order lines and the charge come exclusively from the snapshot taken when the session started.
"""

import logging
from decimal import Decimal
from typing import Any, Callable, Optional, Protocol

from app.plugins.stripe.errors import StripeCheckoutError
from app.plugins.stripe.models import StripeCheckoutSessionORM
from app.schemas.order import CreateOrderPayload
from app.schemas.user import UserInternal
from app.services.checkout.payment_session import (
    base_amount_of,
    delivery_fields,
    order_charge_of,
    order_items_from_snapshot,
)

logger = logging.getLogger(__name__)

STATUS_PAID = "PAID"            # money taken by Stripe, ZenShop order not yet created
STATUS_COMPLETED = "COMPLETED"  # money taken and order created (tx.order_id is set)
STATUS_EXPIRED = "EXPIRED"
STATUS_REFUND_PENDING = "REFUND_PENDING"
STATUS_REFUNDED = "REFUNDED"
TERMINAL_NON_COMPLETABLE_STATUSES = frozenset({STATUS_REFUNDED, STATUS_REFUND_PENDING, STATUS_EXPIRED})
SIMULATED_PAYMENT_PREFIX = "sim_pi_"
AMOUNT_TOLERANCE = Decimal("0.01")


class IOrderPlacement(Protocol):
    """The part of the order controller a payment plugin needs (ISP)."""

    def create_order(self, payload: CreateOrderPayload, current_user: UserInternal, trusted_payment: bool = False) -> Any: ...
    def update_status(self, order_id: int, new_status: str, current_user: Optional[UserInternal] = None) -> Any: ...


class ISessionStore(Protocol):
    def lock(self, tx: StripeCheckoutSessionORM) -> StripeCheckoutSessionORM: ...
    def commit(self) -> None: ...
    def rollback(self) -> None: ...


class StripeOrderFinalizer:
    def __init__(
        self,
        sessions: ISessionStore,
        orders: IOrderPlacement,
        order_lookup: Callable[[int], Optional[Any]],
        order_by_payment_reference: Callable[[str], Optional[Any]],
        environment: str,
        refund_payment: Optional[Callable[[str], Any]] = None,
    ):
        self._sessions = sessions
        self._orders = orders
        self._order_lookup = order_lookup
        self._order_by_payment_reference = order_by_payment_reference
        self._environment = environment
        self._refund_payment = refund_payment

    def record_payment(self, tx: StripeCheckoutSessionORM, payment_intent_id: str) -> StripeCheckoutSessionORM:
        """Durably note that Stripe took the money, before any order is created."""
        if self._environment == "live" and (
            payment_intent_id.startswith(SIMULATED_PAYMENT_PREFIX) or str(tx.session_id or "").startswith("sim_")
        ):
            raise StripeCheckoutError("Simulated payments are not enabled in the current environment.")
        tx = self._sessions.lock(tx)
        if tx.status in TERMINAL_NON_COMPLETABLE_STATUSES:
            raise StripeCheckoutError("This payment session has already been refunded or expired and cannot be completed.")
        if tx.status != STATUS_COMPLETED:
            tx.status = STATUS_PAID
            tx.payment_intent_id = payment_intent_id
        self._sessions.commit()
        return tx

    def finalize_paid_session(self, tx: StripeCheckoutSessionORM, user: UserInternal) -> Any:
        """Return the order of a paid session, creating it at most once."""
        tx = self._sessions.lock(tx)
        if tx.status in TERMINAL_NON_COMPLETABLE_STATUSES:
            raise StripeCheckoutError("This payment session has already been refunded or expired and cannot be completed.")
        if not tx.payment_intent_id:
            raise StripeCheckoutError("The card payment has not been completed.")
        if self._environment == "live" and (
            tx.payment_intent_id.startswith(SIMULATED_PAYMENT_PREFIX) or str(tx.session_id or "").startswith("sim_")
        ):
            raise StripeCheckoutError("Simulated payments are not enabled in the current environment.")
        existing = self._existing_order(tx)
        if existing is not None:
            self._complete(tx, existing.id)
            return existing
        order = self._place_order(tx, user)
        self._complete(tx, order.id)
        return order

    def _existing_order(self, tx: StripeCheckoutSessionORM) -> Optional[Any]:
        if tx.order_id:
            order = self._order_lookup(tx.order_id)
            if order is not None:
                return order
        return self._order_by_payment_reference(tx.payment_intent_id)

    def _complete(self, tx: StripeCheckoutSessionORM, order_id: int) -> None:
        tx.status = STATUS_COMPLETED
        tx.order_id = order_id
        self._sessions.commit()

    def _place_order(self, tx: StripeCheckoutSessionORM, user: UserInternal) -> Any:
        payload = self._order_payload(tx)
        try:
            new_order = self._orders.create_order(payload=payload, current_user=user, trusted_payment=True)
        except Exception as exc:
            logger.error("Internal order registration failed after Stripe payment %s: %s", tx.payment_intent_id, exc, exc_info=True)
            # create_order commits the order before reloading/publishing it: a failure after that commit
            # must not refund a payment whose order already exists (goods would ship unpaid).
            rollback = getattr(self._sessions, "rollback", None)
            if callable(rollback):
                rollback()
            tx = self._sessions.lock(tx)
            committed = self._order_by_payment_reference(tx.payment_intent_id)
            if committed is not None:
                logger.warning(
                    "Order %s was committed for Stripe payment %s despite the error; keeping it, no refund issued.",
                    getattr(committed, "order_number", committed.id), tx.payment_intent_id,
                )
                return self._mark_processing_if_matching(tx, committed, user)
            refunded = self._try_auto_refund(tx)
            tx.status = STATUS_REFUNDED if refunded else STATUS_REFUND_PENDING
            self._sessions.commit()
            if refunded:
                raise StripeCheckoutError("An error occurred while recording the order. Your payment has been automatically refunded.")
            raise StripeCheckoutError("An error occurred while recording the order.")
        return self._mark_processing_if_matching(tx, new_order, user)

    def _mark_processing_if_matching(self, tx: StripeCheckoutSessionORM, new_order: Any, user: UserInternal) -> Any:
        # SECURITY: processing only when the order total matches what was paid (base currency).
        order_total = Decimal(str(getattr(new_order, "total_amount", 0) or 0))
        expected_base = Decimal(str(base_amount_of(tx)))
        if abs(order_total - expected_base) <= AMOUNT_TOLERANCE:
            try:
                self._orders.update_status(order_id=new_order.id, new_status="processing", current_user=user)
            except Exception as exc:
                logger.error(
                    "Order %s created for Stripe payment %s, but status update to 'processing' failed: %s. Left pending for manual review.",
                    getattr(new_order, "order_number", new_order.id), tx.payment_intent_id, exc, exc_info=True,
                )
        else:
            logger.error(
                "Stripe session %s: paid %s %s (base %s %s) but order %s totals %s. Order left pending for manual review.",
                tx.session_id, tx.amount, tx.currency, tx.base_amount, tx.base_currency, new_order.order_number, order_total,
            )
        return new_order

    def _try_auto_refund(self, tx: StripeCheckoutSessionORM) -> bool:
        """Attempt an automatic Stripe refund when order creation fails after payment capture."""
        if not self._refund_payment or not tx.payment_intent_id or tx.payment_intent_id.startswith(SIMULATED_PAYMENT_PREFIX):
            return False
        try:
            self._refund_payment(tx.payment_intent_id)
            logger.warning("Automatic Stripe refund issued for PaymentIntent %s (session %s).", tx.payment_intent_id, tx.session_id)
            return True
        except Exception as refund_exc:
            logger.critical(
                "Automatic Stripe refund FAILED for PaymentIntent %s (session %s): %s. Manual refund required.",
                tx.payment_intent_id, tx.session_id, refund_exc, exc_info=True,
            )
            return False

    def _order_payload(self, tx: StripeCheckoutSessionORM) -> CreateOrderPayload:
        if not tx.cart_items:
            raise StripeCheckoutError("No items linked to the Stripe payment.")
        simulated = tx.payment_intent_id.startswith(SIMULATED_PAYMENT_PREFIX)
        prefix = "[Simulation]" if simulated else f"[Stripe PaymentIntent: {tx.payment_intent_id} ({self._environment.upper()})]"
        return CreateOrderPayload(
            items=order_items_from_snapshot(tx.cart_items),
            **delivery_fields(tx.shipping_info),
            payment_method=tx.payment_method or "Stripe",
            payment_reference=tx.payment_intent_id,
            discount_codes=tx.discount_codes or None,
            customer_notes=f"{prefix} {tx.customer_notes or ''}".strip(),
            charge=order_charge_of(tx),
        )
