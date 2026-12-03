"""Stripe as a wallet processor (``app.core.wallets.IWalletProcessor``): charges Google Pay tokens.

Google Pay tokenizes the card for the ``stripe`` gateway with the store's publishable key; the token is a
Stripe Token (``tok_...``). It becomes the card of a PaymentIntent confirmed on the server for the amount
priced by the core (never the client's). 3-D Secure, when the bank asks for it, is completed in the browser
with Stripe.js (``handleNextAction``) and then confirmed here. The order is placed by the plugin's finalizer,
exactly once per PaymentIntent; the ``payment_intent.succeeded`` webhook settles it if the browser never
comes back.

To verify in Stripe's test mode before production: the token -> PaymentIntent path
(``payment_method_data[card][token]``) is the one described for the Google Pay API direct integration.
"""

import hashlib
import json
import logging
import uuid
from typing import Any, Dict, Optional

from app.core.wallets import FAILED, GOOGLE_PAY, REQUIRES_ACTION, SUCCEEDED, WalletContext, WalletResult
from app.plugins.stripe.checkout import SingleCurrencyChargeQuoter
from app.plugins.stripe.client import (
    STRIPE_DECIMALS,
    StripeAPIError,
    StripeClient,
    build_stripe_client,
    sanitize_stripe_error,
    stripe_exponent,
    stripe_unit_amount,
)
from app.plugins.stripe.errors import StripeCheckoutError
from app.plugins.stripe.finalizer import (
    SIMULATED_PAYMENT_PREFIX,
    TERMINAL_NON_COMPLETABLE_STATUSES,
    StripeOrderFinalizer,
)
from app.plugins.stripe.models import StripeCheckoutSessionORM
from app.plugins.stripe.reconciliation import verify_paid_intent
from app.plugins.stripe.repository import StripeSessionRepository, redact_stale_pii_periodically
from app.services.checkout.payment_session import SHIPPING_FIELDS

logger = logging.getLogger(__name__)

GOOGLE_PAY_STRIPE_VERSION = "2018-10-31"  # value Google documents for the "stripe" gateway
SIMULATED_INTENT_PREFIX = "sim_pi_"
WALLET_LABELS = {GOOGLE_PAY: "Google Pay (Stripe)"}


def token_id(token: str) -> str:
    """The ``tok_...`` id inside the Google Pay token (a JSON Stripe Token); raises on anything else."""
    try:
        data = json.loads(token)
    except (TypeError, ValueError):
        data = {"id": token}
    value = data.get("id") if isinstance(data, dict) else None
    if not isinstance(value, str) or not value.startswith("tok_") or len(value) > 255:
        raise StripeCheckoutError("The wallet returned an invalid payment token.")
    return value


# PaymentIntent states that hold no captured money yet and can still be cancelled.
_CANCELLABLE_STATUSES = frozenset({"requires_payment_method", "requires_confirmation", "requires_action", "requires_capture"})


def release_orphan_intent(client: StripeClient, intent: Dict[str, Any]) -> None:
    """Undo a wallet PaymentIntent that has no ZenShop record: refund it if charged, cancel it otherwise.

    A refund of an intent still in ``requires_action`` fails and leaves it payable (3-D Secure can
    still complete it); cancelling closes it for good.
    """
    intent_id = str(intent.get("id") or "")
    status = intent.get("status")
    try:
        if status == "succeeded":
            client.create_refund(intent_id, idempotency_key=f"auto_refund_orphan_{intent_id}")
            logger.warning("Issued orphan auto-refund for PaymentIntent %s.", intent_id)
        elif status in _CANCELLABLE_STATUSES:
            client.cancel_payment_intent(intent_id, idempotency_key=f"auto_cancel_orphan_{intent_id}")
            logger.warning("Cancelled orphan PaymentIntent %s (status %s).", intent_id, status)
        elif status != "canceled":
            logger.critical("Orphan PaymentIntent %s in status %s cannot be released automatically. Manual review required.", intent_id, status)
    except Exception as release_exc:
        logger.critical(
            "Releasing orphan PaymentIntent %s (status %s) FAILED: %s. Manual refund required.",
            intent_id, status, release_exc, exc_info=True,
        )


class StripeWalletProcessor:
    processor_id = "stripe"
    display_name = "Stripe"

    def __init__(self, client: StripeClient, allow_simulation: bool = False):
        self._client = client
        self._simulate = not client.is_configured and allow_simulation

    def supports(self, wallet: str) -> bool:
        return wallet == GOOGLE_PAY

    # ---- browser configuration -----------------------------------------------------
    def _charge(self, request: Any, ctx: WalletContext):
        quote = ctx.quote(request)
        charges = getattr(ctx, "charges", None) or SingleCurrencyChargeQuoter(getattr(ctx, "store_currency", "EUR"))
        charge = charges.charge(quote.total, getattr(request, "currency", None), None, STRIPE_DECIMALS)
        if stripe_unit_amount(charge.amount, charge.currency) <= 0:
            raise StripeCheckoutError("The order total must be greater than zero to pay by card.")
        return quote, charge

    def client_config(self, wallet: str, request: Any, ctx: WalletContext) -> Dict[str, Any]:
        _quote, charge = self._charge(request, ctx)
        return {
            "tokenization": {
                "type": "PAYMENT_GATEWAY",
                "parameters": {
                    "gateway": "stripe",
                    "stripe:version": GOOGLE_PAY_STRIPE_VERSION,
                    "stripe:publishableKey": self._client.publishable_key,
                },
            },
            "amount": f"{charge.amount:.{stripe_exponent(charge.currency)}f}",
            "currency": charge.currency,
            "country_code": ctx.store_country,
            "publishable_key": self._client.publishable_key,
            "simulated": self._simulate,
            "flow": "token",
        }

    # ---- payment ---------------------------------------------------------------------
    def start(self, wallet: str, token: str, request: Any, ctx: WalletContext) -> WalletResult:
        user_id = getattr(ctx.user, "id", None)
        if not user_id:
            raise StripeCheckoutError("Authentication required to complete the payment.")
        quote, charge = self._charge(request, ctx)
        sessions = StripeSessionRepository(ctx.session)
        redact_stale_pii_periodically(sessions)
        if self._simulate:
            intent = {"id": f"{SIMULATED_INTENT_PREFIX}{uuid.uuid4().hex}", "status": "succeeded"}
        else:
            intent = self._create_intent(token_id(token), charge, ctx, wallet)
        tx = sessions.add(StripeCheckoutSessionORM(
            session_id=intent["id"], user_id=user_id,
            amount=float(charge.amount), currency=charge.currency,
            base_amount=float(charge.base_amount), base_currency=charge.base_currency,
            exchange_rate=float(charge.exchange_rate), payment_method=WALLET_LABELS.get(wallet, "Stripe"),
            status="CREATED", cart_items=[line.snapshot() for line in quote.lines],
            shipping_info=request.model_dump(mode="json", include=set(SHIPPING_FIELDS)),
            discount_codes=getattr(request, "discount_codes", None) or [],
            customer_notes=getattr(request, "customer_notes", None),
        ))
        try:
            sessions.commit()
        except Exception as exc:
            ctx.session.rollback()
            existing = sessions.get_by_session_id(intent["id"])
            if existing is not None:
                if existing.user_id is None or existing.user_id != user_id:
                    raise StripeCheckoutError("Card payment session not found.") from exc
                if existing.status in TERMINAL_NON_COMPLETABLE_STATUSES:
                    raise StripeCheckoutError("This payment session has already been refunded or expired and cannot be completed.") from exc
                if existing.order_id:
                    return WalletResult(
                        SUCCEEDED,
                        reference=existing.session_id,
                        order_id=existing.order_id,
                        order_number=getattr(existing.order, "order_number", None),
                    )
                return self._outcome(intent, existing, ctx)
            logger.error("Failed to persist Stripe wallet session for PaymentIntent %s: %s", intent["id"], exc, exc_info=True)
            if not self._simulate:
                release_orphan_intent(self._client, intent)
            raise StripeCheckoutError("An error occurred while recording the payment. Please try again.") from exc
        return self._outcome(intent, tx, ctx)

    def confirm(self, wallet: str, reference: str, ctx: WalletContext) -> WalletResult:
        if not reference or not reference.startswith(("pi_", SIMULATED_INTENT_PREFIX)):
            raise StripeCheckoutError("Card payment session not found.")
        sessions = StripeSessionRepository(ctx.session)
        tx = sessions.get_by_session_id(reference)
        user_id = getattr(ctx.user, "id", None)
        if tx is None or tx.user_id is None or not user_id or tx.user_id != user_id:
            raise StripeCheckoutError("Card payment session not found.")
        if tx.status in TERMINAL_NON_COMPLETABLE_STATUSES:
            raise StripeCheckoutError("This payment session has already been refunded or expired and cannot be completed.")
        if tx.order_id:
            return WalletResult(SUCCEEDED, reference=reference, order_id=tx.order_id,
                                order_number=getattr(tx.order, "order_number", None))
        return self._outcome(self._retrieve(reference), tx, ctx)

    # ---- helpers ------------------------------------------------------------------
    def _create_intent(self, card_token: str, charge: Any, ctx: WalletContext, wallet: str) -> Dict[str, Any]:
        unit_amount = stripe_unit_amount(charge.amount, charge.currency)
        params = {
            "amount": unit_amount,
            "currency": charge.currency.lower(),
            "payment_method_types": ["card"],
            "payment_method_data": {"type": "card", "card": {"token": card_token}},
            "confirm": "true",
            "use_stripe_sdk": "true",  # 3-D Secure, when required, is completed with Stripe.js
            "description": f"{ctx.store_name} order",
            "metadata": {
                "zenshop_user_id": ctx.user.id, "wallet": wallet,
                "base_amount": str(charge.base_amount), "base_currency": charge.base_currency,
                "exchange_rate": str(charge.exchange_rate),
            },
        }
        idempotency_key = hashlib.sha256(
            f"{ctx.user.id}:{card_token}:{unit_amount}:{charge.currency.upper()}".encode()
        ).hexdigest()
        try:
            return self._client.create_payment_intent(params, idempotency_key=idempotency_key)
        except StripeAPIError as exc:
            logger.warning(
                "Stripe wallet payment refused (status %s, details: %s)",
                exc.status_code, sanitize_stripe_error(exc.details),
            )
            raise StripeCheckoutError("Unable to complete the payment. Please try another card.")

    def _retrieve(self, intent_id: str) -> Dict[str, Any]:
        if intent_id.startswith(SIMULATED_INTENT_PREFIX):
            if not self._simulate:
                raise StripeCheckoutError("Simulated payments are not enabled in the current environment.")
            return {"id": intent_id, "status": "succeeded"}
        try:
            return self._client.retrieve_payment_intent(intent_id)
        except StripeAPIError as exc:
            logger.error(
                "Stripe PaymentIntent lookup failed for %s (status: %s, details: %s)",
                intent_id, exc.status_code, sanitize_stripe_error(exc.details),
            )
            raise StripeCheckoutError("Unable to verify the card payment. Please try again.")

    def _outcome(self, intent: Dict[str, Any], tx: StripeCheckoutSessionORM, ctx: WalletContext) -> WalletResult:
        status = intent.get("status")
        if status == "requires_action":
            return WalletResult(REQUIRES_ACTION, reference=tx.session_id, client_action={
                "type": "stripe_next_action", "client_secret": intent.get("client_secret"),
                "publishable_key": self._client.publishable_key,
            })
        if status != "succeeded":
            return WalletResult(FAILED, reference=tx.session_id, message="The payment was not completed.")
        if tx.session_id.startswith(SIMULATED_INTENT_PREFIX):
            if not self._simulate:
                raise StripeCheckoutError("Simulated payments are not enabled in the current environment.")
            payment_intent = f"{SIMULATED_PAYMENT_PREFIX}{tx.session_id}"
        else:
            payment_intent = verify_paid_intent(intent, tx, expected_livemode=self._client.environment == "live")
        finalizer = self._finalizer(ctx)
        tx = finalizer.record_payment(tx, payment_intent)
        order = finalizer.finalize_paid_session(tx, ctx.user)
        return WalletResult(SUCCEEDED, reference=tx.session_id, order_id=order.id, order_number=order.order_number)

    def _finalizer(self, ctx: WalletContext) -> StripeOrderFinalizer:
        from app.core.collaborators import order_repository_for

        orders = order_repository_for(ctx.session)
        return StripeOrderFinalizer(
            sessions=StripeSessionRepository(ctx.session), orders=ctx.orders, order_lookup=orders.get,
            order_by_payment_reference=orders.find_by_payment_reference, environment=self._client.environment,
            refund_payment=lambda pi: self._client.create_refund(pi, idempotency_key=f"auto_refund_{pi}"),
        )


def stripe_wallet_processor(settings: Dict[str, Any], allow_simulation: bool) -> Optional[StripeWalletProcessor]:
    """The processor for the decrypted store ``settings``; None while Stripe is not configured (outside simulation)."""
    client = build_stripe_client(settings)
    if not client.is_configured and not allow_simulation:
        return None
    return StripeWalletProcessor(client, allow_simulation=allow_simulation)
