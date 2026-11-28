"""Stripe plugin checkout gateway: the card button it declares and the client flow it registers on the storefront.

Run from a ZenShop checkout (it needs ZenShop's conftest and database fixtures):
install the plugin as app/plugins/stripe, copy this file into ZenShop/tests/ and run pytest.
"""

from app.core.plugin_contracts import CheckoutGatewayProvider
from app.core.plugin_registry import PluginRegistry
from app.plugins.stripe.plugin import StripePlugin


def test_declares_a_valid_primary_checkout_button():
    plugin = StripePlugin()
    assert isinstance(plugin, CheckoutGatewayProvider)
    registry = PluginRegistry()
    registry.register(plugin)
    [gateway] = registry.get_active_checkout_gateways()
    assert (gateway["id"], gateway["name"], gateway["slot"]) == ("stripe", "Stripe", "primary")
    assert 'data-gateway="stripe"' in gateway["button_html"] and "{label}" not in gateway["button_html"]


def test_registers_its_flow_and_the_shared_stripe_checkout(client):
    from app.core.plugins import plugin_manager
    from tests.conftest import CUSTOMER_HEADERS, TestingSessionLocal

    with TestingSessionLocal() as session:
        plugin_manager.toggle_plugin("stripe", True, session)
    page = client.get("/checkout", headers=CUSTOMER_HEADERS).text
    assert "window.ZenShopStripeCheckout = {" in page
    assert "/api/v1/plugins/stripe/create-session" in page and "id: 'stripe'" in page
