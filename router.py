"""FastAPI router of the Stripe plugin: HTTP adapter over the checkout and webhook services."""

import logging
from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.concurrency import run_in_threadpool
from sqlalchemy.orm import Session

from app.core.collaborators import checkout_quote_service_for, order_repository_for
from app.core.config import settings
from app.core.permissions import get_storefront_user
from app.core.rate_limit import checkout_limiter
from app.db.session import get_db
from app.plugins.stripe.failure_mail import PaymentFailedMailer
from app.plugins.stripe.methods import SETTING_KEY, capture_on_shipment_enabled, parse_methods
from app.plugins.stripe.checkout import SingleCurrencyChargeQuoter, StripeCheckoutService
from app.plugins.stripe.client import StripeClient, StripeSignatureError, stripe_client_from_settings
from app.plugins.stripe.finalizer import IOrderPlacement, StripeOrderFinalizer
from app.plugins.stripe.repository import StripeSessionRepository
from app.plugins.stripe.schemas import ConfirmStripeSessionRequest, CreateStripeSessionRequest, StripeConfigResponse
from app.plugins.stripe.webhooks import StripeWebhookHandler
from app.repositories.user import UserRepository
from app.routes.order import get_order_controller
from app.schemas.user import UserInternal
from app.services.auth.email_verification import ensure_email_verified
from app.services.purchasing import IPurchasingPolicy, get_purchasing_policy
from app.services.store_settings import IStoreSettingsProvider, get_store_settings_provider
from app.services.user_mapper import UserMapperService

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/stripe", tags=["Plugin: Stripe"])

MAX_WEBHOOK_BODY_BYTES = 1024 * 1024


_DEV_ENVIRONMENTS = frozenset({"dev", "development", "local", "test", "testing"})


def _simulation_allowed(app_settings: Any) -> bool:
    """Allow payment simulation only in explicit dev/test environments when explicitly permitted.

    Uses the core's ``payment_simulation_allowed`` (ALLOW_PAYMENT_SIMULATION) when the core has it.
    """
    allowed = getattr(app_settings, "payment_simulation_allowed", None)
    if isinstance(allowed, bool):
        return allowed
    env = str(getattr(app_settings, "ENVIRONMENT", "") or "").strip().lower()
    if env not in _DEV_ENVIRONMENTS:
        return False
    return bool(getattr(app_settings, "ALLOW_PAYMENT_SIMULATION", False))


def get_stripe_client(store: IStoreSettingsProvider = Depends(get_store_settings_provider)) -> StripeClient:
    return stripe_client_from_settings(store.get_or_create_settings())


def get_stripe_order_finalizer(
    client: StripeClient = Depends(get_stripe_client),
    db: Session = Depends(get_db),
    order_ctrl: IOrderPlacement = Depends(get_order_controller),
) -> StripeOrderFinalizer:
    orders = order_repository_for(db)
    return StripeOrderFinalizer(
        sessions=StripeSessionRepository(db),
        orders=order_ctrl,
        order_lookup=orders.get,
        order_by_payment_reference=orders.find_by_payment_reference,
        environment=client.environment,
        refund_payment=lambda pi: client.create_refund(pi, idempotency_key=f"auto_refund_{pi}"),
    )


def get_stripe_checkout_service(
    client: StripeClient = Depends(get_stripe_client),
    store: IStoreSettingsProvider = Depends(get_store_settings_provider),
    db: Session = Depends(get_db),
    finalizer: StripeOrderFinalizer = Depends(get_stripe_order_finalizer),
) -> StripeCheckoutService:
    store_settings = store.get_or_create_settings()
    return StripeCheckoutService(
        client=client,
        sessions=StripeSessionRepository(db),
        quoter=checkout_quote_service_for(db, store),
        charges=SingleCurrencyChargeQuoter(getattr(store_settings, "currency", None) or "EUR"),
        finalizer=finalizer,
        store_name=getattr(store_settings, "store_name", "") or "ZenShop",
        allow_simulation=_simulation_allowed(settings),
        methods=parse_methods((getattr(store_settings, "extra_settings", None) or {}).get(SETTING_KEY)),
        capture_on_shipment=capture_on_shipment_enabled(getattr(store_settings, "extra_settings", None)),
    )


def get_stripe_webhook_handler(
    client: StripeClient = Depends(get_stripe_client),
    db: Session = Depends(get_db),
    finalizer: StripeOrderFinalizer = Depends(get_stripe_order_finalizer),
    store_settings: IStoreSettingsProvider = Depends(get_store_settings_provider),
) -> StripeWebhookHandler:
    users = UserRepository(db)

    def load_user(user_id: int) -> Optional[UserInternal]:
        user = users.get(user_id)
        return UserMapperService.orm_to_internal(user) if user else None

    def notify_failure(user: UserInternal, tx: Any) -> None:
        import app.services.email as email_module
        from app.services.email.models import EmailMessage

        store = store_settings.get_or_create_settings()
        mailer = PaymentFailedMailer(
            deliver=email_module.get_email_service(db=db).send, message_factory=EmailMessage,
            base_url=str(settings.PUBLIC_BASE_URL), store_name=getattr(store, "store_name", "") or "",
        )
        mailer.send(user.email, user.first_name or "", float(tx.amount), tx.currency, getattr(user, "language", None))

    return StripeWebhookHandler(
        client=client, sessions=StripeSessionRepository(db), finalizer=finalizer, user_loader=load_user,
        notify_failure=notify_failure,
    )


def _same_origin_url(request: Request, candidate: Optional[str], default_path: str) -> str:
    """Path/query of the candidate on the trusted store origin (prevents open redirects)."""
    from urllib.parse import parse_qsl, urlencode, urlsplit
    from app.core.security import get_safe_base_url

    base = get_safe_base_url(request).rstrip("/")
    path = default_path
    if candidate and isinstance(candidate, str):
        raw = candidate.strip()
        if "\\" not in raw and not any(ord(c) < 32 or ord(c) == 127 for c in raw):
            parts = urlsplit(raw)
            if (
                not parts.scheme
                and not parts.netloc
                and parts.path.startswith("/")
                and not parts.path.startswith("//")
                and ".." not in parts.path.split("/")
            ):
                filtered_query = urlencode([
                    (k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True)
                    if k not in ("stripe_return", "session_id")
                ])
                path = parts.path + (f"?{filtered_query}" if filtered_query else "")
    return f"{base}{path}"


@router.get("/config", response_model=StripeConfigResponse, summary="Public Stripe configuration")
def get_stripe_config(
    store: IStoreSettingsProvider = Depends(get_store_settings_provider),
    client: StripeClient = Depends(get_stripe_client),
) -> StripeConfigResponse:
    return StripeConfigResponse(
        is_configured=client.is_configured,
        publishable_key=client.publishable_key if client.is_configured else "",
        environment=client.environment,
        currency=store.get_or_create_settings().currency or "EUR",
    )


@router.post("/create-session", summary="Start a Stripe Checkout payment (cards, Google Pay, Apple Pay)",
             dependencies=[Depends(checkout_limiter)])
def create_stripe_session(
    request: Request,
    payload: CreateStripeSessionRequest,
    checkout: StripeCheckoutService = Depends(get_stripe_checkout_service),
    current_user: UserInternal = Depends(get_storefront_user),
    purchasing_policy: IPurchasingPolicy = Depends(get_purchasing_policy),
) -> Dict[str, Any]:
    purchasing_policy.assert_purchases_enabled()
    ensure_email_verified(current_user)
    success = _same_origin_url(request, payload.success_path, "/checkout")
    separator = "&" if "?" in success else "?"
    return checkout.create_session(
        payload, current_user,
        # Stripe substitutes {CHECKOUT_SESSION_ID} itself; it must stay unescaped.
        success_url=f"{success}{separator}stripe_return=1&session_id={{CHECKOUT_SESSION_ID}}",
        cancel_url=_same_origin_url(request, payload.cancel_path, "/checkout"),
    )


@router.post("/confirm", summary="Verify a paid Stripe Checkout Session and place the order",
             dependencies=[Depends(checkout_limiter)])
def confirm_stripe_session(
    payload: ConfirmStripeSessionRequest,
    current_user: UserInternal = Depends(get_storefront_user),
    checkout: StripeCheckoutService = Depends(get_stripe_checkout_service),
    purchasing_policy: IPurchasingPolicy = Depends(get_purchasing_policy),
) -> Dict[str, Any]:
    purchasing_policy.assert_purchases_enabled()
    ensure_email_verified(current_user)
    return checkout.confirm_session(payload, current_user)


@router.post("/webhook", summary="Receive signed Stripe webhook events")
async def handle_stripe_webhook(
    request: Request,
    handler: StripeWebhookHandler = Depends(get_stripe_webhook_handler),
) -> Dict[str, Any]:
    content_length = request.headers.get("content-length")
    if content_length and content_length.isdigit() and int(content_length) > MAX_WEBHOOK_BODY_BYTES:
        raise HTTPException(status_code=status.HTTP_413_CONTENT_TOO_LARGE, detail="Webhook payload exceeds maximum allowed size.")
    chunks = bytearray()
    async for chunk in request.stream():
        chunks.extend(chunk)
        if len(chunks) > MAX_WEBHOOK_BODY_BYTES:
            raise HTTPException(status_code=status.HTTP_413_CONTENT_TOO_LARGE, detail="Webhook payload exceeds maximum allowed size.")
    raw_body = bytes(chunks)
    try:
        # The handler does blocking DB and Stripe API calls: keep them off the event loop.
        result = await run_in_threadpool(handler.handle, raw_body, request.headers.get("stripe-signature", ""))
    except StripeSignatureError as exc:
        logger.warning("Stripe webhook rejected: %s", exc)
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid Stripe webhook signature.")
    if result.get("status") == "retry":
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="Webhook processing deferred; please retry.")
    return result
