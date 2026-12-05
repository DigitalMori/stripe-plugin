"""Reconciliation of a Stripe Checkout Session against the server-side snapshot (pure rules, SRP).

Shared by the browser confirmation and by webhooks: only a session that is complete and paid,
for exactly the snapshotted amount and currency, settles an order.
"""

import logging
from typing import Any, Dict, Optional

from app.plugins.stripe.client import stripe_unit_amount
from app.plugins.stripe.errors import StripeCheckoutError

logger = logging.getLogger(__name__)


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _verify_livemode_and_owner(obj: Dict[str, Any], tx: Any, expected_livemode: Optional[bool], kind: str) -> None:
    reference = getattr(tx, "session_id", "?")
    if expected_livemode is True and obj.get("livemode") is not True:
        logger.error("Missing or non-live livemode for Stripe %s %s: got %s", kind, reference, obj.get("livemode"))
        raise StripeCheckoutError("Invalid response from the payment provider.")
    if expected_livemode is not None and "livemode" in obj:
        if bool(obj["livemode"]) != expected_livemode:
            logger.error("Livemode mismatch for Stripe %s %s: got %s vs expected %s", kind, reference, obj.get("livemode"), expected_livemode)
            raise StripeCheckoutError("Invalid response from the payment provider.")
    tx_user_id = getattr(tx, "user_id", None)
    if tx_user_id is not None:
        client_ref = obj.get("client_reference_id")
        if client_ref is not None and str(client_ref) != str(tx_user_id):
            logger.error("Owner mismatch (client_reference_id) for Stripe %s %s", kind, reference)
            raise StripeCheckoutError("Invalid response from the payment provider.")
        meta_user = (obj.get("metadata") or {}).get("zenshop_user_id")
        if meta_user is not None and str(meta_user) != str(tx_user_id):
            logger.error("Owner mismatch (metadata.zenshop_user_id) for Stripe %s %s", kind, reference)
            raise StripeCheckoutError("Invalid response from the payment provider.")


def _verify_charge_not_reversed(charge: Any, reference: str) -> None:
    """An expanded charge that was refunded (even partially) or disputed never settles an order."""
    if not isinstance(charge, dict):
        return
    if charge.get("refunded") is True or (charge.get("amount_refunded") or 0) > 0:
        logger.warning("Stripe charge of %s was refunded before the order was placed", reference)
        raise StripeCheckoutError("The payment has already been refunded.")
    if charge.get("disputed") is True:
        logger.warning("Stripe charge of %s is disputed", reference)
        raise StripeCheckoutError("The payment is disputed and cannot be completed.")


def is_payment_authorized(session: Dict[str, Any]) -> bool:
    """The customer finished Checkout and the card is only authorized (manual capture): the money is held, not taken.

    Read from the PaymentIntent, not from ``payment_status``, which Stripe may report as unpaid for a held payment.
    """
    payment_intent = session.get("payment_intent")
    return (
        session.get("status") == "complete"
        and isinstance(payment_intent, dict)
        and payment_intent.get("status") == "requires_capture"
    )


def is_payment_pending(session: Dict[str, Any]) -> bool:
    """The customer finished Checkout but a delayed method (e.g. SEPA debit) has not settled yet: the webhook will."""
    return (
        session.get("status") == "complete" and session.get("payment_status") == "unpaid"
        and not is_payment_authorized(session)
    )


def verify_paid_session(session: Dict[str, Any], tx: Any, expected_livemode: Optional[bool] = None) -> str:
    """Return the PaymentIntent id when ``session`` pays the snapshot ``tx``; raise otherwise."""
    reference = getattr(tx, "session_id", "?")
    if session.get("id") != tx.session_id:
        logger.error("Stripe session id mismatch for %s: got %s", reference, session.get("id"))
        raise StripeCheckoutError("Invalid response from the payment provider.")
    _verify_livemode_and_owner(session, tx, expected_livemode, "session")
    authorized = is_payment_authorized(session)
    if session.get("status") != "complete" or (session.get("payment_status") != "paid" and not authorized):
        logger.warning("Stripe session %s not paid (status %s, payment_status %s)", reference, session.get("status"), session.get("payment_status"))
        raise StripeCheckoutError("The card payment has not been completed.")
    if session.get("refunded") is True or (session.get("amount_refunded") or 0) > 0:
        raise StripeCheckoutError("The payment has already been refunded.")

    expected_units = stripe_unit_amount(tx.amount, tx.currency)
    paid_units = session.get("amount_total")
    paid_currency = (session.get("currency") or "").upper()
    if paid_currency != (tx.currency or "").upper():
        logger.error("Currency mismatch for Stripe session %s: paid %s vs expected %s", reference, paid_currency, tx.currency)
        raise StripeCheckoutError("Currency reconciliation failed: the currency does not match the expected order.")
    if not _is_strict_int(paid_units) or paid_units != expected_units:
        logger.error("Amount mismatch for Stripe session %s: paid %s vs expected %s (%s)", reference, paid_units, expected_units, tx.currency)
        raise StripeCheckoutError("Amount reconciliation failed: the paid amount does not match the expected order.")

    payment_intent = session.get("payment_intent")
    if isinstance(payment_intent, dict):
        if payment_intent.get("refunded") is True or (payment_intent.get("amount_refunded") or 0) > 0:
            raise StripeCheckoutError("The payment has already been refunded.")
        if "status" in payment_intent and payment_intent.get("status") not in ("succeeded", "requires_capture"):
            logger.warning("Stripe session %s paid but its PaymentIntent is %s", reference, payment_intent.get("status"))
            raise StripeCheckoutError("The card payment has not been completed.")
        _verify_charge_not_reversed(payment_intent.get("latest_charge"), reference)
        payment_intent = payment_intent.get("id")
    if not payment_intent:
        raise StripeCheckoutError("Invalid response from the payment provider.")
    return str(payment_intent)


def verify_paid_intent(intent: Dict[str, Any], tx: Any, expected_livemode: Optional[bool] = None) -> str:
    """Return the PaymentIntent id when ``intent`` (wallet payments) pays the snapshot ``tx``; raise otherwise."""
    reference = getattr(tx, "session_id", "?")
    if intent.get("id") != tx.session_id:
        logger.error("Stripe PaymentIntent id mismatch for %s: got %s", reference, intent.get("id"))
        raise StripeCheckoutError("Invalid response from the payment provider.")
    _verify_livemode_and_owner(intent, tx, expected_livemode, "PaymentIntent")
    if intent.get("status") != "succeeded":
        raise StripeCheckoutError("The card payment has not been completed.")
    if intent.get("refunded") is True or (intent.get("amount_refunded") or 0) > 0:
        raise StripeCheckoutError("The payment has already been refunded.")
    _verify_charge_not_reversed(intent.get("latest_charge"), reference)
    if (intent.get("currency") or "").upper() != (tx.currency or "").upper():
        logger.error("Currency mismatch for Stripe PaymentIntent %s", reference)
        raise StripeCheckoutError("Currency reconciliation failed: the currency does not match the expected order.")
    paid_units = intent.get("amount_received", intent.get("amount"))
    if not _is_strict_int(paid_units) or paid_units != stripe_unit_amount(tx.amount, tx.currency):
        logger.error("Amount mismatch for Stripe PaymentIntent %s", reference)
        raise StripeCheckoutError("Amount reconciliation failed: the paid amount does not match the expected order.")
    return intent["id"]
