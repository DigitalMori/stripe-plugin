"""Stripe Checkout use cases: start a hosted payment session, confirm it, place the order.

Security invariants (mirroring PayPal):
- every session belongs to the authenticated user who started it and can never be claimed by another;
- the amount is computed server-side from the cart; the customer's currency is only a request that
  the presentment policy honours with a server-side ECB rate, and the result is snapshotted;
- only a complete, paid session whose amount and currency match the snapshot creates an order
  (``reconciliation``), at most once (``StripeOrderFinalizer``), whether confirm or webhook wins;
- simulated sessions exist only when Stripe is not configured and simulation is allowed (DEBUG);
- provider error details are logged, never returned to the client.
"""

from dataclasses import dataclass
from decimal import Decimal
import hashlib
import inspect
import json
import logging
import time
import uuid
from typing import Any, Callable, Dict, Optional, Protocol
from urllib.parse import urlsplit

from sqlalchemy.exc import IntegrityError

from app.core.currencies import DEFAULT_CURRENCY, normalize_code, quantize
from app.core.delivery_methods import DeliveryMethod
from app.core.exceptions import AuthenticationFailedError, BusinessRuleViolationError, DomainValidationError
from app.plugins.stripe.client import (
    STRIPE_DECIMALS,
    StripeAPIError,
    StripeClient,
    sanitize_stripe_error,
    stripe_unit_amount,
)
from app.plugins.stripe.errors import StripeCheckoutError, StripeSessionForbiddenError
from app.plugins.stripe.finalizer import (
    SIMULATED_PAYMENT_PREFIX,
    STATUS_FAILED,
    TERMINAL_NON_COMPLETABLE_STATUSES,
    StripeOrderFinalizer,
)
from app.plugins.stripe.methods import method_label, paid_method_type
from app.plugins.stripe.models import StripeCheckoutSessionORM
from app.plugins.stripe.reconciliation import is_payment_authorized, is_payment_pending, verify_paid_session
from app.plugins.stripe.repository import StripeSessionRepository, redact_stale_pii_periodically
from app.plugins.stripe.schemas import ConfirmStripeSessionRequest, CreateStripeSessionRequest
from app.schemas.user import UserInternal
from app.services.checkout import CheckoutQuote
from app.services.checkout.payment_session import SHIPPING_FIELDS

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class ChargeQuote:
    amount: Decimal
    currency: str
    base_amount: Decimal
    base_currency: str
    exchange_rate: Decimal = Decimal("1")

    def as_dict(self) -> Dict[str, Any]:
        return {
            "amount": float(self.amount),
            "currency": self.currency,
            "base_amount": float(self.base_amount),
            "base_currency": self.base_currency,
            "exchange_rate": float(self.exchange_rate),
        }


class SingleCurrencyChargeQuoter:
    """Charges in the store's single base currency (no multi-currency conversion)."""

    def __init__(self, store_currency: str = DEFAULT_CURRENCY):
        self._currency = normalize_code(store_currency) or DEFAULT_CURRENCY

    def charge(
        self,
        base_amount: Any,
        requested: Optional[str] = None,
        accepted: Any = None,
        decimals: Any = None,
    ) -> ChargeQuote:
        rounded = quantize(base_amount, self._currency)
        return ChargeQuote(
            amount=rounded,
            currency=self._currency,
            base_amount=rounded,
            base_currency=self._currency,
            exchange_rate=Decimal("1"),
        )

SIMULATED_SESSION_PREFIX = "sim_cs_"
PAYMENT_METHOD_LABELS = {"card": "Stripe", "google_pay": "Google Pay (Stripe)"}
IDEMPOTENCY_BUCKET_SECONDS = 30
# Stripe's default is 24 h: the server-side price, ECB rate and stock check would be honoured for a day.
# Stripe accepts 30 min to 24 h; one hour leaves time for 3-D Secure and bank redirects.
SESSION_LIFETIME_SECONDS = 3600


def _is_valid_checkout_url(url: Any) -> bool:
    """Allow only HTTPS redirect URLs hosted on checkout.stripe.com without credentials or control chars."""
    if not isinstance(url, str) or not url:
        return False
    if any(ord(c) < 32 or ord(c) == 127 for c in url):
        return False
    parts = urlsplit(url)
    return (
        parts.scheme == "https"
        and parts.hostname == "checkout.stripe.com"
        and parts.username is None
        and parts.password is None
    )


class ICheckoutQuoter(Protocol):
    def quote(
        self, items: Any, discount_codes: Any = None, user_id: Optional[int] = None,
        delivery_method: DeliveryMethod = DeliveryMethod.SHIPPING,
        shipping_country: Optional[str] = None, billing_country: Optional[str] = None,
        shipping_postal_code: Optional[str] = None,
    ) -> CheckoutQuote: ...


def _supports_kwarg(fn: Any, name: str) -> bool:
    try:
        params = inspect.signature(fn).parameters
        return name in params or any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
    except (TypeError, ValueError):
        return False


_STRIPE_LOCALES = frozenset({"auto", "de", "en", "es", "fr", "it", "nl", "pl", "pt", "ro", "sv"})


def _stripe_locale(raw: Optional[str]) -> Optional[str]:
    if not raw:
        return None
    code = str(raw).strip().lower().split("-")[0].split("_")[0]
    return code if code in _STRIPE_LOCALES else None


class IChargeQuoter(Protocol):
    def charge(self, base_amount: Any, requested: Optional[str], accepted: Any = None, decimals: Any = None) -> ChargeQuote: ...


class StripeCheckoutService:
    def __init__(
        self,
        client: StripeClient,
        sessions: StripeSessionRepository,
        quoter: ICheckoutQuoter,
        charges: IChargeQuoter,
        finalizer: StripeOrderFinalizer,
        store_name: str,
        allow_simulation: bool,
        clock: Callable[[], float] = time.time,
        methods: Optional[List[str]] = None,
        capture_on_shipment: bool = False,
    ):
        self._client = client
        self._sessions = sessions
        self._quoter = quoter
        self._charges = charges
        self._finalizer = finalizer
        self._store_name = store_name or "ZenShop"
        self._allow_simulation = allow_simulation
        self._clock = clock
        self._methods = list(methods or [])
        self._capture_on_shipment = capture_on_shipment

    # ---- create ------------------------------------------------------------------

    def create_session(
        self, request: CreateStripeSessionRequest, user: UserInternal, success_url: str, cancel_url: str,
    ) -> Dict[str, Any]:
        if not user or not user.id:
            raise AuthenticationFailedError("Authentication required to start a card payment.")
        # The countries decide where the sale is taxed (OSS, exports): the charged amount must be the
        # same VAT-inclusive total that order placement computes, or the order is held for review.
        quote_kwargs: Dict[str, Any] = {
            "user_id": user.id,
            "delivery_method": DeliveryMethod.coerce(request.delivery_method),
            "shipping_country": request.shipping_country,
            "billing_country": request.billing_country,
        }
        if _supports_kwarg(self._quoter.quote, "shipping_postal_code"):
            quote_kwargs["shipping_postal_code"] = getattr(request, "shipping_postal_code", None)
        quote = self._quoter.quote(request.items, request.discount_codes, **quote_kwargs)
        charge = self._charges.charge(quote.total, request.currency, None, STRIPE_DECIMALS)
        if stripe_unit_amount(charge.amount, charge.currency) <= 0:
            raise StripeCheckoutError("The order total must be greater than zero to pay by card.")

        if isinstance(self._sessions, StripeSessionRepository):
            redact_stale_pii_periodically(self._sessions)
        session_id, checkout_url, simulated = self._start_provider_session(charge, request, user, success_url, cancel_url)
        self._sessions.add(StripeCheckoutSessionORM(
            session_id=session_id,
            user_id=user.id,
            amount=float(charge.amount),
            currency=charge.currency,
            base_amount=float(charge.base_amount),
            base_currency=charge.base_currency,
            exchange_rate=float(charge.exchange_rate),
            payment_method=PAYMENT_METHOD_LABELS[request.wallet],
            status="CREATED",
            cart_items=[line.snapshot() for line in quote.lines],
            shipping_info=request.model_dump(mode="json", include=set(SHIPPING_FIELDS)),
            discount_codes=request.discount_codes or [],
            customer_notes=request.customer_notes,
        ))
        try:
            self._sessions.commit()
        except IntegrityError as exc:
            if hasattr(self._sessions, "rollback"):
                self._sessions.rollback()
            existing = self._sessions.get_by_session_id(session_id)
            if existing is None or existing.user_id != user.id:
                raise StripeCheckoutError("Unable to start the card payment. Please try again later.") from exc
        return {
            "session_id": session_id,
            "url": checkout_url,
            "is_simulated": simulated,
            "environment": "simulation" if simulated else self._client.environment,
            **charge.as_dict(),
        }

    def _start_provider_session(
        self, charge: ChargeQuote, request: CreateStripeSessionRequest, user: UserInternal, success_url: str, cancel_url: str,
    ):
        if not self._client.is_configured:
            if not self._allow_simulation:
                raise StripeCheckoutError("Card payments are not configured in the current environment.")
            return f"{SIMULATED_SESSION_PREFIX}{uuid.uuid4().hex}", None, True
        bucket = int(self._clock() // IDEMPOTENCY_BUCKET_SECONDS)
        # Derived from the bucket, not the clock, so an idempotent retry sends identical parameters.
        expires_at = (bucket + 1) * IDEMPOTENCY_BUCKET_SECONDS + SESSION_LIFETIME_SECONDS
        params: Dict[str, Any] = {
            "mode": "payment",
            "success_url": success_url,
            "cancel_url": cancel_url,
            "expires_at": expires_at,
            "client_reference_id": str(user.id),
            "customer_email": getattr(user, "email", None) or request.shipping_email,
            "line_items": [{
                "quantity": 1,
                "price_data": {
                    "currency": charge.currency.lower(),
                    "unit_amount": stripe_unit_amount(charge.amount, charge.currency),
                    "product_data": {"name": f"{self._store_name} order"},
                },
            }],
            "metadata": {
                "zenshop_user_id": user.id,
                "base_amount": str(charge.base_amount),
                "base_currency": charge.base_currency,
                "exchange_rate": str(charge.exchange_rate),
                "wallet": request.wallet,
            },
            "payment_intent_data": {"metadata": {"zenshop_user_id": user.id}},
        }
        if self._capture_on_shipment:  # the card is only authorized; the order's shipment captures it
            params["payment_intent_data"]["capture_method"] = "manual"
        if self._methods:  # empty: Stripe offers the methods enabled in the dashboard for this amount and country
            params["payment_method_types"] = self._methods
        stripe_locale = _stripe_locale(getattr(request, "locale", None))
        if stripe_locale:
            params["locale"] = stripe_locale
        idempotency_payload = json.dumps({
            "user_id": user.id,
            "amount": str(charge.amount),
            "currency": charge.currency,
            "items": [i.model_dump(mode="json") if hasattr(i, "model_dump") else str(i) for i in request.items],
            "delivery_method": str(request.delivery_method or ""),
            "shipping_info": request.model_dump(mode="json", include=set(SHIPPING_FIELDS)),
            "discount_codes": request.discount_codes or [],
            "customer_notes": request.customer_notes or "",
            "wallet": request.wallet,
            "capture_on_shipment": self._capture_on_shipment,
            "success_url": success_url,
            "cancel_url": cancel_url,
            "bucket": bucket,
        }, sort_keys=True)
        idempotency_key = hashlib.sha256(idempotency_payload.encode()).hexdigest()
        try:
            data = self._client.create_checkout_session(params, idempotency_key=idempotency_key)
        except StripeAPIError as exc:
            logger.error(
                "Stripe session creation failed (status: %s, details: %s)",
                exc.status_code, sanitize_stripe_error(exc.details),
            )
            if (exc.details or {}).get("code") == "amount_too_small":
                raise StripeCheckoutError("The order total is below the minimum amount accepted for card payments.")
            raise StripeCheckoutError("Unable to start the card payment. Please try again later.")
        if not data.get("id") or not _is_valid_checkout_url(data.get("url")):
            raise StripeCheckoutError("Invalid response from the payment provider.")
        return data["id"], data["url"], False

    # ---- confirm -----------------------------------------------------------------

    def confirm_session(self, request: ConfirmStripeSessionRequest, user: UserInternal) -> Dict[str, Any]:
        if not user or not user.id:
            raise AuthenticationFailedError("Authentication required to complete the order.")
        tx = self._authorized_session(request.session_id, user)
        if tx.status == STATUS_FAILED:
            raise StripeCheckoutError("The payment failed. Please place the order again with another payment method.")
        if tx.status in TERMINAL_NON_COMPLETABLE_STATUSES:
            raise StripeCheckoutError("This payment session has already been refunded or expired and cannot be completed.")
        is_sim_record = (
            tx.session_id.startswith(SIMULATED_SESSION_PREFIX)
            or (tx.payment_intent_id or "").startswith(SIMULATED_PAYMENT_PREFIX)
        )
        if is_sim_record and (self._client.is_configured or not self._allow_simulation):
            raise StripeCheckoutError("Simulated payments are not enabled in the current environment.")
        already_completed = bool(tx.order_id)

        # Until an order exists, every confirmation asks Stripe again: a payment recorded earlier may have
        # been refunded (even partially) or disputed since, and must not become an order.
        if not already_completed:
            simulated = (
                not self._client.is_configured and self._allow_simulation
                and tx.session_id.startswith(SIMULATED_SESSION_PREFIX)
            )
            if simulated:
                self._revalidate(tx, user)
                payment_intent = f"{SIMULATED_PAYMENT_PREFIX}{tx.session_id}"
            else:
                paid = self._retrieve(tx.session_id)
                if is_payment_pending(paid):
                    return {"success": True, "pending": True, "order_number": None, "currency": tx.currency, "amount": tx.amount}
                payment_intent = verify_paid_session(paid, tx, expected_livemode=self._client.environment == "live")
            tx = self._finalizer.record_payment(tx, payment_intent, **({"authorized": True} if not simulated and is_payment_authorized(paid) else {}))
            if not simulated:
                self._finalizer.note_payment_method(tx, method_label(paid_method_type(paid)))

        order = self._finalizer.finalize_paid_session(tx, user)
        simulated = tx.payment_intent_id.startswith(SIMULATED_PAYMENT_PREFIX)
        result = {
            "success": True,
            "order_number": order.order_number,
            "order_id": order.id,
            "transaction_id": tx.payment_intent_id,
            "payment_method": tx.payment_method,
            "amount": tx.amount,
            "currency": tx.currency,
            "environment": "simulation" if simulated else self._client.environment,
            "is_simulated": simulated,
        }
        if already_completed:
            result["idempotent"] = True
        return result

    def _revalidate(self, tx: StripeCheckoutSessionORM, user: UserInternal) -> None:
        """Simulated sessions charge nothing: re-check stock/discounts as a real capture would."""
        from types import SimpleNamespace
        items = [SimpleNamespace(product_id=i["product_id"], variant_id=i.get("variant_id"),
                                 size_value=i.get("size_value"), quantity=i["quantity"]) for i in tx.cart_items or []]
        try:
            shipping = tx.shipping_info or {}
            reval_kwargs: Dict[str, Any] = {
                "user_id": user.id,
                "delivery_method": DeliveryMethod.coerce(shipping.get("delivery_method")),
                "shipping_country": shipping.get("shipping_country"),
                "billing_country": shipping.get("billing_country"),
            }
            if _supports_kwarg(self._quoter.quote, "shipping_postal_code"):
                reval_kwargs["shipping_postal_code"] = shipping.get("shipping_postal_code")
            self._quoter.quote(items, tx.discount_codes or None, **reval_kwargs)
        except (DomainValidationError, BusinessRuleViolationError) as exc:
            raise StripeCheckoutError(str(exc)) from exc

    def _authorized_session(self, session_id: str, user: UserInternal) -> StripeCheckoutSessionORM:
        if not session_id or not session_id.startswith(("cs_", SIMULATED_SESSION_PREFIX)):
            raise StripeCheckoutError("Card payment session not found.")
        tx = self._sessions.get_by_session_id(session_id)
        if not tx:
            raise StripeCheckoutError("Card payment session not found.")
        if tx.user_id is None or tx.user_id != user.id:
            raise StripeSessionForbiddenError("Unauthorized access: the payment session belongs to another user.")
        return tx

    def _retrieve(self, session_id: str) -> Dict[str, Any]:
        try:
            return self._client.retrieve_checkout_session(session_id)
        except StripeAPIError as exc:
            logger.error(
                "Stripe session lookup failed for %s (status: %s, details: %s)",
                session_id, exc.status_code, sanitize_stripe_error(exc.details),
            )
            raise StripeCheckoutError("Unable to verify the card payment. Please try again.")
