import html
from pathlib import Path
from typing import List, Dict, Any, Optional

from app.core.i18n import N_, _
from fastapi import APIRouter
from sqlalchemy.orm import Session
from app.core.payment_methods import PaymentMethodRule
from app.core.plugins import BasePlugin
from app.plugins.stripe.models import StripeCheckoutSessionORM
from app.plugins.stripe.router import router as stripe_api_router

_CHECKOUT_BUTTON_TEMPLATE_PATH = Path(__file__).resolve().parent / "templates" / "checkout_button.html"
# Checkout flow registration (shared with wallet plugins such as Google Pay) and the return callback.
# Stripe.js step of wallet payments (3-D Secure): ZenShopWalletActions.stripe(action).
_STOREFRONT_SCRIPTS = [
    "stripe/templates/checkout_gateway.jinja2", "stripe/templates/checkout_return.jinja2",
    "stripe/templates/wallet_action.jinja2",
]


class StripePlugin(BasePlugin):
    """Stripe Checkout integration: hosted card payments, plus Google Pay / Apple Pay wallets."""

    id = "stripe"
    name = "Stripe Payments"
    version = "2.4.1"
    description = "Stripe Checkout for cards and wallets, charged in the customer's currency; processes Google Pay tokens for the Google Pay plugin."
    author = "ZenShop Team"
    provides_payment_method = True

    def get_wallet_processor(self, settings: Dict[str, Any]) -> Optional[Any]:
        """Charges Google Pay tokens (core contract ``app.core.wallets``); None until Stripe is configured."""
        from app.core.config import settings as app_settings
        from app.plugins.stripe.router import _simulation_allowed
        from app.plugins.stripe.wallet import stripe_wallet_processor
        return stripe_wallet_processor(settings, allow_simulation=_simulation_allowed(app_settings))

    def get_storefront_csp_sources(self) -> Dict[str, List[str]]:
        """Stripe.js, loaded only for the 3-D Secure step of a wallet payment."""
        return {
            "script-src": ["https://js.stripe.com"],
            "frame-src": ["https://js.stripe.com", "https://hooks.stripe.com"],
            "connect-src": ["https://api.stripe.com"],
        }

    def get_models(self) -> List[Any]:
        return [StripeCheckoutSessionORM]

    def get_api_router(self) -> Optional[APIRouter]:
        """Expose Stripe REST API endpoints under /api/v1/plugins/stripe."""
        return stripe_api_router

    def get_checkout_gateway(self) -> Dict[str, Any]:
        """The card button of the storefront checkout (the client flow is registered by checkout_gateway.jinja2)."""
        button = _CHECKOUT_BUTTON_TEMPLATE_PATH.read_text(encoding="utf-8") if _CHECKOUT_BUTTON_TEMPLATE_PATH.exists() else ""
        return {
            "id": self.id,
            "name": "Stripe",
            "slot": "primary",
            "button_html": button.replace("{label}", html.escape(_("Pay with Card (Stripe)"))),
        }

    def get_storefront_scripts(self) -> List[str]:
        return list(_STOREFRONT_SCRIPTS)

    def get_storefront_hooks(self) -> Dict[str, List[str]]:
        return {"storefront_scripts": list(_STOREFRONT_SCRIPTS)}

    def get_extra_settings_schema(self) -> List[Dict[str, Any]]:
        return [
            {
                "key": "stripe_public_key",
                "label": N_("Stripe Public Key"),
                "type": "text",
                "default": "",
                "description": N_("Enter your Stripe Publishable Key (pk_test_... or pk_live_...)."),
            },
            {
                "key": "stripe_secret_key",
                "label": N_("Stripe Secret Key"),
                "type": "password",
                "default": "",
                "description": N_("Enter your Stripe Secret Key (sk_test_... or sk_live_...)."),
            },
            {
                "key": "stripe_webhook_secret",
                "label": N_("Stripe Webhook Signing Secret"),
                "type": "password",
                "default": "",
                "description": N_("Signing secret (whsec_...) of the endpoint /api/v1/plugins/stripe/webhook, listening to checkout.session.completed, checkout.session.async_payment_succeeded, checkout.session.async_payment_failed, checkout.session.expired, payment_intent.succeeded, charge.refunded and charge.dispute.created."),
            },
            {
                "key": "stripe_capture_on_shipment",
                "label": N_("Capture the payment when the order ships"),
                "type": "boolean",
                "default": False,
                "description": N_("Off: the card is charged at checkout. On: the card is only authorized and the order's shipment takes the money (cancelling the order releases it). A card authorization lasts about 7 days: capture fails after that and the customer has to pay again. Only methods that support it are offered at checkout."),
            },
            {
                "key": "stripe_payment_methods",
                "label": N_("Allowed payment methods"),
                "type": "text",
                "default": "",
                "description": N_("Optional. Comma-separated Stripe method ids to offer (e.g. card,ideal,bancontact,sepa_debit,klarna). Leave empty to offer every method enabled in your Stripe Dashboard (Settings > Payment methods) for the order's amount and country."),
            },
        ]

    def get_custom_layout_widgets(self) -> List[Dict[str, Any]]:
        return [
            {
                "type": "plugin_widget",
                "plugin_id": "stripe",
                "widget_id": "stripe_button_widget",
                "title": N_("Stripe Checkout Button"),
                "description": N_("Displays a Stripe checkout button"),
                "icon": "ti ti-brand-stripe",
                "grapesjs_block": {
                    "id": "zenshop-plugin-stripe",
                    "label": N_("Stripe Button"),
                    "category": "ZenShop Widgets",
                    "content": """
                        <div class="zenshop-dynamic-widget w-full my-4" data-widget="plugin-widget" data-zenshop-widget="plugin-widget" data-plugin="stripe" data-widget-id="stripe_button_widget">
                            <button type="button" data-gateway="stripe" class="w-full py-3.5 bg-[#635BFF] text-white font-black text-sm hover:bg-[#7A73FF] shadow-lg shadow-[#635BFF]/20 flex items-center justify-center gap-2 rounded-md transition-all active:scale-[0.98]">
                                <i class="ti ti-credit-card text-xl"></i>
                                <span>Pay with Card (Stripe)</span>
                            </button>
                        </div>
                    """,
                    "attributes": {"class": "gjs-block-custom"},
                },
            }
        ]

    def get_payment_method_rules(self) -> List[PaymentMethodRule]:
        """Stripe orders require a verified server-side capture flow before placement."""
        return [PaymentMethodRule(aliases=("stripe",), match_substring=True, requires_verified_capture=True)]

    def get_refund_gateway(self, session: Session) -> Optional[Any]:
        """Refunds of the orders Stripe took (core contract ``RefundGatewayProvider``); None until configured."""
        from app.plugins.stripe.client import stripe_client_from_settings
        from app.plugins.stripe.refunds import StripeRefundGateway
        from app.plugins.stripe.repository import StripeSessionRepository
        from app.repositories.settings import SettingsRepository

        client = stripe_client_from_settings(SettingsRepository(session).get_settings())
        return StripeRefundGateway(client, StripeSessionRepository(session)) if client.is_configured else None

    def get_capture_gateway(self, session: Session) -> Optional[Any]:
        """Capture and release of the authorized payments (core contract ``PaymentCaptureProvider``).

        Available whenever Stripe is configured, even with the setting off: an authorization taken earlier
        must still be captured or released.
        """
        from app.plugins.stripe.captures import StripeCaptureGateway
        from app.plugins.stripe.client import stripe_client_from_settings
        from app.plugins.stripe.repository import StripeSessionRepository
        from app.repositories.settings import SettingsRepository

        client = stripe_client_from_settings(SettingsRepository(session).get_settings())
        return StripeCaptureGateway(client, StripeSessionRepository(session)) if client.is_configured else None

    def on_enable(self, session: Session) -> None:
        pass

    def user_deletion_blockers(self, user_id: int, session: Session) -> List[str]:
        """Refuse to delete a customer whose Stripe payment was taken but has neither an order nor a refund.

        Asked by the core before the account is deleted: with ON DELETE CASCADE the session (the only
        record of that payment in ZenShop) would disappear with it.
        """
        from app.plugins.stripe.repository import StripeSessionRepository

        return [
            f"Stripe payment {tx.payment_intent_id or tx.session_id} ({tx.status}) has no order and must be refunded first"
            for tx in StripeSessionRepository(session).unsettled_of_user(user_id)
        ]

    def removal_blockers(self, session: Session) -> List[str]:
        """Refuse to disable or uninstall Stripe while payments depend on it (core contract ``PluginRemovalGuard``).

        Disabled, its confirmations and webhooks stop answering; uninstalled, its table (the only record of the
        payment in ZenShop) is dropped. Money taken without an order would be neither completed nor refunded.
        """
        from app.plugins.stripe.repository import StripeSessionRepository

        repo = StripeSessionRepository(session)
        reasons = [
            f"Stripe payment {tx.payment_intent_id or tx.session_id} ({tx.status}) has no order and must be completed or refunded first"
            for tx in repo.unsettled()
        ]
        held = len(repo.awaiting_capture())
        if held:
            reasons.append(f"{held} Stripe payment(s) are only authorized: their orders must ship (capture) or be cancelled (release) first")
        in_progress = len(repo.in_progress())
        if in_progress:
            reasons.append(f"{in_progress} Stripe payment(s) started in the last hours may still be completed by the customer")
        return reasons

    def on_user_delete(self, user_id: int, session: Session) -> None:
        """Drop the deleted customer's checkout sessions (and their PII) where the DB did not cascade."""
        from app.plugins.stripe.repository import StripeSessionRepository

        repo = StripeSessionRepository(session)
        try:
            repo.delete_of_user(user_id)
            repo.commit()
        except Exception:
            repo.rollback()
            raise
