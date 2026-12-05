"""Stripe payment methods: the store's allow-list and the label of the method actually used."""

from types import SimpleNamespace
from unittest.mock import MagicMock

from app.plugins.stripe.checkout import StripeCheckoutService
from app.plugins.stripe.finalizer import StripeOrderFinalizer
from app.plugins.stripe.methods import method_label, paid_method_type, parse_methods


def test_parse_methods_keeps_valid_ids_once_in_order():
    assert parse_methods("Card, ideal;bancontact  ideal, <b>, x, sepa_debit") == ["card", "ideal", "bancontact", "sepa_debit"]
    assert parse_methods("") == [] and parse_methods(None) == []


def test_method_label_names_known_and_unknown_methods():
    assert method_label("ideal") == "Stripe · iDEAL"
    assert method_label("some_new_method") == "Stripe · Some New Method"
    assert method_label(None) == method_label("<script>") == "Stripe"


def test_paid_method_type_reads_the_expanded_charge():
    session = {"payment_intent": {"latest_charge": {"payment_method_details": {"type": "bancontact"}}}}
    assert paid_method_type(session) == "bancontact"
    assert paid_method_type({"payment_intent": "pi_1"}) is None
    assert paid_method_type({}) is None


def _service(methods):
    client = MagicMock(is_configured=True, environment="test")
    client.create_checkout_session.return_value = {"id": "cs_1", "url": "https://checkout.stripe.com/c/pay/cs_1"}
    service = StripeCheckoutService(client, MagicMock(), MagicMock(), MagicMock(), MagicMock(), "Shop", False, methods=methods)
    return service, client


def _start(service):
    charge = SimpleNamespace(amount=10, currency="EUR", base_amount=10, base_currency="EUR", exchange_rate=1)
    request = SimpleNamespace(shipping_email="a@b.it", wallet="card", locale=None, items=[], delivery_method=None,
                              model_dump=lambda **kw: {}, discount_codes=None, customer_notes=None)
    service._start_provider_session(charge, request, SimpleNamespace(id=1, email="a@b.it"), "https://s/ok", "https://s/ko")


def test_session_offers_only_the_allowed_methods():
    service, client = _service(["card", "ideal"])
    _start(service)
    assert client.create_checkout_session.call_args.args[0]["payment_method_types"] == ["card", "ideal"]


def test_session_without_an_allow_list_leaves_methods_to_the_dashboard():
    service, client = _service([])
    _start(service)
    assert "payment_method_types" not in client.create_checkout_session.call_args.args[0]


def test_note_payment_method_labels_unsettled_sessions_only():
    sessions = MagicMock()
    sessions.lock.side_effect = lambda tx: tx
    finalizer = StripeOrderFinalizer.__new__(StripeOrderFinalizer)
    finalizer._sessions = sessions
    tx = SimpleNamespace(order_id=None, payment_method="Stripe")
    finalizer.note_payment_method(tx, "Stripe · iDEAL")
    assert tx.payment_method == "Stripe · iDEAL"
    finalizer.note_payment_method(tx, "Evil")
    tx.payment_method = "Google Pay (Stripe)"
    finalizer.note_payment_method(tx, "Stripe · Card")
    assert tx.payment_method == "Google Pay (Stripe)"
    tx.payment_method = "Stripe · iDEAL"
    assert tx.payment_method == "Stripe · iDEAL"
    done = SimpleNamespace(order_id=7, payment_method="Stripe")
    finalizer.note_payment_method(done, "Stripe · iDEAL")
    assert done.payment_method == "Stripe"
