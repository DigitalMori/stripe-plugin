"""Reconciliation of a Stripe Checkout Session against the server-side snapshot (pure rules, SRP).

Shared by the browser confirmation and by webhooks: only a session that is complete and paid,
for exactly the snapshotted amount and currency, settles an order.
"""

import logging
from typing import Any, Dict

from app.plugins.stripe.client import stripe_unit_amount
from app.plugins.stripe.errors import StripeCheckoutError

logger = logging.getLogger(__name__)


def verify_paid_session(session: Dict[str, Any], tx: Any) -> str:
    """Return the PaymentIntent id when ``session`` pays the snapshot ``tx``; raise otherwise."""
    reference = getattr(tx, "session_id", "?")
    if session.get("id") != tx.session_id:
        logger.error("Stripe session id mismatch for %s: got %s", reference, session.get("id"))
        raise StripeCheckoutError("Invalid response from the payment provider.")
    if session.get("status") != "complete" or session.get("payment_status") != "paid":
        logger.warning("Stripe session %s not paid (status %s, payment_status %s)", reference, session.get("status"), session.get("payment_status"))
        raise StripeCheckoutError("The card payment has not been completed.")

    expected_units = stripe_unit_amount(tx.amount, tx.currency)
    paid_units = session.get("amount_total")
    paid_currency = (session.get("currency") or "").upper()
    if paid_currency != (tx.currency or "").upper():
        logger.error("Currency mismatch for Stripe session %s: paid %s vs expected %s", reference, paid_currency, tx.currency)
        raise StripeCheckoutError("Currency reconciliation failed: the currency does not match the expected order.")
    if paid_units != expected_units:
        logger.error("Amount mismatch for Stripe session %s: paid %s vs expected %s (%s)", reference, paid_units, expected_units, tx.currency)
        raise StripeCheckoutError("Amount reconciliation failed: the paid amount does not match the expected order.")

    payment_intent = session.get("payment_intent")
    if isinstance(payment_intent, dict):
        payment_intent = payment_intent.get("id")
    if not payment_intent:
        raise StripeCheckoutError("Invalid response from the payment provider.")
    return str(payment_intent)


def verify_paid_intent(intent: Dict[str, Any], tx: Any) -> str:
    """Return the PaymentIntent id when ``intent`` (wallet payments) pays the snapshot ``tx``; raise otherwise."""
    reference = getattr(tx, "session_id", "?")
    if intent.get("id") != tx.session_id:
        logger.error("Stripe PaymentIntent id mismatch for %s: got %s", reference, intent.get("id"))
        raise StripeCheckoutError("Invalid response from the payment provider.")
    if intent.get("status") != "succeeded":
        raise StripeCheckoutError("The card payment has not been completed.")
    if intent.get("refunded") is True or (intent.get("amount_refunded") or 0) > 0:
        raise StripeCheckoutError("The payment has already been refunded.")
    if (intent.get("currency") or "").upper() != (tx.currency or "").upper():
        logger.error("Currency mismatch for Stripe PaymentIntent %s", reference)
        raise StripeCheckoutError("Currency reconciliation failed: the currency does not match the expected order.")
    if intent.get("amount_received", intent.get("amount")) != stripe_unit_amount(tx.amount, tx.currency):
        logger.error("Amount mismatch for Stripe PaymentIntent %s", reference)
        raise StripeCheckoutError("Amount reconciliation failed: the paid amount does not match the expected order.")
    return intent["id"]
