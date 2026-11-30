"""FastAPI router of the Stripe plugin: HTTP adapter over the checkout and webhook services."""

import logging
from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.core.collaborators import checkout_quote_service_for, order_repository_for
from app.core.config import settings
from app.core.permissions import get_storefront_user
from app.core.rate_limit import checkout_limiter
from app.db.session import get_db
from app.plugins.stripe.checkout import StripeCheckoutService
from app.plugins.stripe.client import StripeClient, StripeSignatureError, stripe_client_from_settings
from app.plugins.stripe.finalizer import IOrderPlacement, StripeOrderFinalizer
from app.plugins.stripe.repository import StripeSessionRepository
from app.plugins.stripe.schemas import ConfirmStripeSessionRequest, CreateStripeSessionRequest, StripeConfigResponse
from app.plugins.stripe.webhooks import StripeWebhookHandler
from app.repositories.user import UserRepository
from app.routes.order import get_order_controller
from app.schemas.user import UserInternal
from app.services.auth.email_verification import ensure_email_verified
from app.services.currency import PresentmentCurrencyPolicy, get_presentment_policy
from app.services.purchasing import IPurchasingPolicy, get_purchasing_policy
from app.services.store_settings import IStoreSettingsProvider, get_store_settings_provider
from app.services.user_mapper import UserMapperService

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/stripe", tags=["Plugin: Stripe"])

MAX_WEBHOOK_BODY_BYTES = 1024 * 1024


def _simulation_allowed(app_settings: Any) -> bool:
    """Allow payment simulation only outside production and when explicitly permitted (or DEBUG in dev)."""
    env = str(getattr(app_settings, "ENVIRONMENT", "") or "").lower()
    if env in ("prod", "production"):
        return False
    explicit = getattr(app_settings, "ALLOW_PAYMENT_SIMULATION", None)
    if explicit is not None:
        return bool(explicit)
    return bool(getattr(app_settings, "DEBUG", False))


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
    presentment: PresentmentCurrencyPolicy = Depends(get_presentment_policy),
) -> StripeCheckoutService:
    return StripeCheckoutService(
        client=client,
        sessions=StripeSessionRepository(db),
        quoter=checkout_quote_service_for(db, store),
        charges=presentment,
        finalizer=finalizer,
        store_name=getattr(store.get_or_create_settings(), "store_name", "") or "ZenShop",
        allow_simulation=_simulation_allowed(settings),
    )


def get_stripe_webhook_handler(
    client: StripeClient = Depends(get_stripe_client),
    db: Session = Depends(get_db),
    finalizer: StripeOrderFinalizer = Depends(get_stripe_order_finalizer),
) -> StripeWebhookHandler:
    users = UserRepository(db)

    def load_user(user_id: int) -> Optional[UserInternal]:
        user = users.get(user_id)
        return UserMapperService.orm_to_internal(user) if user else None

    return StripeWebhookHandler(client=client, sessions=StripeSessionRepository(db), finalizer=finalizer, user_loader=load_user)


def _same_origin_url(request: Request, candidate: Optional[str], default_path: str) -> str:
    """Path/query of the candidate on the trusted store origin (prevents open redirects)."""
    from urllib.parse import urlsplit
    from app.core.security import get_safe_base_url

    base = get_safe_base_url(request).rstrip("/")
    path = default_path
    if candidate and isinstance(candidate, str):
        parts = urlsplit(candidate.strip())
        if parts.path.startswith("/") and not parts.path.startswith("//"):
            path = parts.path + (f"?{parts.query}" if parts.query else "")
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
    raw_body = await request.body()
    if len(raw_body) > MAX_WEBHOOK_BODY_BYTES:
        raise HTTPException(status_code=status.HTTP_413_CONTENT_TOO_LARGE, detail="Webhook payload exceeds maximum allowed size.")
    try:
        return handler.handle(raw_body, request.headers.get("stripe-signature", ""))
    except StripeSignatureError as exc:
        logger.warning("Stripe webhook rejected: %s", exc)
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid Stripe webhook signature.")
