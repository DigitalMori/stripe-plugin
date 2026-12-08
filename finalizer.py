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
STATUS_AUTHORIZED = "AUTHORIZED"  # money held on the card (manual capture), order created: captured when it ships
STATUS_VOIDED = "VOIDED"          # the authorization was released (order cancelled): the customer was never charged
STATUS_EXPIRED = "EXPIRED"
STATUS_REFUND_PENDING = "REFUND_PENDING"
STATUS_REFUNDED = "REFUNDED"
STATUS_FAILED = "FAILED"        # a delayed method (e.g. SEPA debit) was refused after the customer left Checkout
STATUS_DISPUTED = "DISPUTED"    # chargeback opened before any order existed: it must never get one
TERMINAL_NON_COMPLETABLE_STATUSES = frozenset({STATUS_REFUNDED, STATUS_REFUND_PENDING, STATUS_EXPIRED, STATUS_FAILED, STATUS_DISPUTED, STATUS_VOIDED})
# Order statuses whose goods have not left the store yet: a refund/dispute can still stop fulfilment.
UNFULFILLED_ORDER_STATUSES = frozenset({"pending", "processing"})
# Orders a return already refunded or cancelled: a refund event of the provider has nothing left to change.
REFUND_RECORDED_ORDER_STATUSES = frozenset({"refunded", "partially_refunded", "cancelled"})
SIMULATED_PAYMENT_PREFIX = "sim_pi_"
AMOUNT_TOLERANCE = Decimal("0.01")
# CreateOrderPayload.customer_notes limit: the payment prefix plus the customer's notes must fit in it.
MAX_ORDER_NOTES_LENGTH = 2000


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

    def record_payment(
        self, tx: StripeCheckoutSessionORM, payment_intent_id: str, authorized: bool = False,
    ) -> StripeCheckoutSessionORM:
        """Durably note that Stripe took (or, ``authorized``, holds) the money, before any order is created."""
        if self._environment == "live" and (
            payment_intent_id.startswith(SIMULATED_PAYMENT_PREFIX) or str(tx.session_id or "").startswith("sim_")
        ):
            raise StripeCheckoutError("Simulated payments are not enabled in the current environment.")
        tx = self._sessions.lock(tx)
        if tx.status in TERMINAL_NON_COMPLETABLE_STATUSES:
            raise StripeCheckoutError("This payment session has already been refunded or expired and cannot be completed.")
        if tx.payment_intent_id and tx.payment_intent_id != payment_intent_id:
            # A session settles exactly one PaymentIntent: never re-point it to another payment.
            logger.critical(
                "Stripe session %s already records PaymentIntent %s; refusing to replace it with %s.",
                tx.session_id, tx.payment_intent_id, payment_intent_id,
            )
            raise StripeCheckoutError("Invalid response from the payment provider.")
        if tx.status != STATUS_COMPLETED and not (tx.status == STATUS_AUTHORIZED and tx.order_id):
            tx.status = STATUS_AUTHORIZED if authorized else STATUS_PAID
            tx.payment_intent_id = payment_intent_id
        self._sessions.commit()
        return tx

    def note_payment_method(self, tx: StripeCheckoutSessionORM, label: str) -> None:
        """Show the method the customer paid with (``Stripe · iDEAL``) on the order; only a plain ``Stripe`` label
        (a wallet keeps its own) of a session without an order is replaced."""
        if tx.order_id or tx.payment_method != "Stripe" or label == tx.payment_method or not label.startswith("Stripe"):
            return
        tx = self._sessions.lock(tx)
        tx.payment_method = label[:50]
        self._sessions.commit()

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
        return self._owned_order_by_reference(tx)

    def _owned_order_by_reference(self, tx: StripeCheckoutSessionORM) -> Optional[Any]:
        """The order carrying this PaymentIntent, only if it belongs to the session's owner."""
        order = self._order_by_payment_reference(tx.payment_intent_id)
        if order is None:
            return None
        owner = getattr(order, "user_id", None)
        if owner is not None and owner != tx.user_id:
            logger.critical(
                "Order %s carries Stripe PaymentIntent %s but belongs to user %s, not to session owner %s. Manual review required.",
                getattr(order, "order_number", getattr(order, "id", "?")), tx.payment_intent_id, owner, tx.user_id,
            )
            raise StripeCheckoutError("An error occurred while recording the order.")
        return order

    # ---- after-payment events (refunds and disputes made outside the checkout) -------

    def payment_refunded(self, tx: StripeCheckoutSessionORM, fully: bool) -> None:
        """Stripe returned money of a session: stop fulfilment of its order when nothing shipped yet."""
        tx = self._sessions.lock(tx)
        if not fully:
            logger.critical(
                "Stripe PaymentIntent %s (session %s, order %s) was partially refunded outside ZenShop. Manual review required.",
                tx.payment_intent_id, tx.session_id, tx.order_id,
            )
            self._sessions.commit()
            return
        tx.status = STATUS_REFUNDED
        self._sessions.commit()
        self._hold_order(tx, "cancelled", "fully refunded")

    def payment_disputed(self, tx: StripeCheckoutSessionORM) -> None:
        """A chargeback was opened: put an unshipped order back to pending until the dispute is resolved.

        Without an order yet, the session can no longer be completed: neither the browser confirmation
        nor a later webhook may turn disputed money into an order.
        """
        tx = self._sessions.lock(tx)
        if not tx.order_id and tx.status not in TERMINAL_NON_COMPLETABLE_STATUSES:
            tx.status = STATUS_DISPUTED
        self._sessions.commit()
        self._hold_order(tx, "pending", "disputed (chargeback)")

    def _hold_order(self, tx: StripeCheckoutSessionORM, new_status: str, reason: str) -> None:
        order = self._order_lookup(tx.order_id) if tx.order_id else None
        if order is None:
            logger.critical("Stripe PaymentIntent %s (session %s) was %s; no ZenShop order is linked.", tx.payment_intent_id, tx.session_id, reason)
            return
        label = getattr(order, "order_number", order.id)
        current = str(getattr(order, "status", "") or "").lower()
        if new_status == "cancelled" and current in REFUND_RECORDED_ORDER_STATUSES:
            logger.info("Stripe PaymentIntent %s was %s: order %s is already '%s' (refund made through ZenShop).", tx.payment_intent_id, reason, label, current)
            return
        if current not in UNFULFILLED_ORDER_STATUSES:
            logger.critical(
                "Stripe PaymentIntent %s was %s but order %s is already '%s'. Manual review required.",
                tx.payment_intent_id, reason, label, current,
            )
            return
        if current != new_status:
            try:
                self._orders.update_status(order_id=order.id, new_status=new_status)
            except Exception as exc:
                logger.critical(
                    "Stripe PaymentIntent %s was %s; moving order %s to '%s' FAILED: %s. Manual review required.",
                    tx.payment_intent_id, reason, label, new_status, exc, exc_info=True,
                )
                return
        logger.critical("Stripe PaymentIntent %s was %s: order %s set to '%s'.", tx.payment_intent_id, reason, label, new_status)

    def _complete(self, tx: StripeCheckoutSessionORM, order_id: int) -> None:
        if tx.status != STATUS_AUTHORIZED:  # a held payment stays so until the order ships and it is captured
            tx.status = STATUS_COMPLETED
        tx.order_id = order_id
        self._sessions.commit()

    def _place_order(self, tx: StripeCheckoutSessionORM, user: UserInternal) -> Any:
        try:
            # Built inside the try: a payload the core rejects must refund the payment, not strand it.
            payload = self._order_payload(tx)
            new_order = self._orders.create_order(payload=payload, current_user=user, trusted_payment=True)
        except Exception as exc:
            logger.error("Internal order registration failed after Stripe payment %s: %s", tx.payment_intent_id, exc, exc_info=True)
            # create_order commits the order before reloading/publishing it: a failure after that commit
            # must not refund a payment whose order already exists (goods would ship unpaid).
            rollback = getattr(self._sessions, "rollback", None)
            if callable(rollback):
                rollback()
            tx = self._sessions.lock(tx)
            committed = self._owned_order_by_reference(tx)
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
            customer_notes=_order_notes(prefix, tx.customer_notes),
            charge=order_charge_of(tx),
        )


def _order_notes(prefix: str, notes: Optional[str]) -> str:
    """The payment prefix followed by the customer's notes, truncated to the order notes limit."""
    return f"{prefix} {notes or ''}".strip()[:MAX_ORDER_NOTES_LENGTH]
