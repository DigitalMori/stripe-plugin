from app.core.i18n import N_
from typing import List, Dict, Any, Optional
from fastapi import APIRouter
from sqlalchemy.orm import Session
from app.core.payment_methods import PaymentMethodRule
from app.core.plugins import BasePlugin


class StripePlugin(BasePlugin):
    """Stripe integration plugin providing a Stripe checkout widget."""

    id = "stripe"
    name = "Stripe Payments"
    version = "1.0.0"
    description = "Integrates Stripe payment widget for the storefront."
    author = "ZenShop Team"
    provides_payment_method = True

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
            }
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
