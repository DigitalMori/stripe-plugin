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
_STOREFRONT_SCRIPTS = ["stripe/templates/checkout_gateway.jinja2", "stripe/templates/checkout_return.jinja2"]


class StripePlugin(BasePlugin):
    """Stripe Checkout integration: hosted card payments, plus Google Pay / Apple Pay wallets."""

    id = "stripe"
    name = "Stripe Payments"
    version = "2.1.0"
    description = "Stripe Checkout for cards, Google Pay and Apple Pay, charged in the customer's currency."
    author = "ZenShop Team"
    provides_payment_method = True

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
                "type": "text",
                "default": "",
                "description": N_("Enter your Stripe Secret Key (sk_test_... or sk_live_...)."),
            },
            {
                "key": "stripe_webhook_secret",
                "label": N_("Stripe Webhook Signing Secret"),
                "type": "text",
                "default": "",
                "description": N_("Signing secret (whsec_...) of the endpoint /api/v1/plugins/stripe/webhook, listening to checkout.session.completed, checkout.session.async_payment_succeeded and checkout.session.expired."),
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

    def on_enable(self, session: Session) -> None:
        pass
