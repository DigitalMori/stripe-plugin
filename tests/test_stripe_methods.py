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


# ---- delayed methods ---------------------------------------------------------------

from app.plugins.stripe.errors import StripeCheckoutError
from app.plugins.stripe.reconciliation import is_payment_pending
from app.plugins.stripe.webhooks import StripeWebhookHandler
import pytest


def test_pending_means_checkout_complete_but_unpaid():
    assert is_payment_pending({"status": "complete", "payment_status": "unpaid"})
    assert not is_payment_pending({"status": "complete", "payment_status": "paid"})
    assert not is_payment_pending({"status": "open", "payment_status": "unpaid"})


def _confirm_service(session, status="CREATED"):
    tx = SimpleNamespace(session_id="cs_1", user_id=7, status=status, order_id=None, payment_intent_id=None,
                         currency="EUR", amount=10.0)
    sessions = MagicMock()
    sessions.get_by_session_id.return_value = tx
    client = MagicMock(is_configured=True, environment="test")
    client.retrieve_checkout_session.return_value = session
    finalizer = MagicMock()
    service = StripeCheckoutService(client, sessions, MagicMock(), MagicMock(), finalizer, "Shop", False)
    return service, finalizer


def _confirm(service):
    from app.plugins.stripe.schemas import ConfirmStripeSessionRequest
    return service.confirm_session(ConfirmStripeSessionRequest(session_id="cs_1"), SimpleNamespace(id=7))


def test_confirm_of_a_delayed_payment_answers_pending_without_an_order():
    service, finalizer = _confirm_service({"id": "cs_1", "status": "complete", "payment_status": "unpaid"})
    result = _confirm(service)
    assert result["pending"] is True and result["order_number"] is None
    finalizer.record_payment.assert_not_called()
    finalizer.finalize_paid_session.assert_not_called()


def test_confirm_of_a_failed_delayed_payment_tells_the_customer():
    service, _ = _confirm_service({}, status="FAILED")
    with pytest.raises(StripeCheckoutError, match="failed"):
        _confirm(service)


def _handler(tx):
    sessions = MagicMock()
    sessions.get_by_session_id.return_value = tx
    sessions.lock.side_effect = lambda t: t
    handler = StripeWebhookHandler.__new__(StripeWebhookHandler)
    handler._sessions = sessions
    handler._user_loader = lambda _id: None
    handler._notify_failure = None
    return handler


def test_async_failure_closes_an_open_session_and_drops_its_personal_data():
    tx = SimpleNamespace(session_id="cs_1", status="CREATED", order_id=None, shipping_info={"a": 1}, customer_notes="n", user_id=7)
    _handler(tx)._fail({"id": "cs_1"})
    assert tx.status == "FAILED" and tx.shipping_info == {} and tx.customer_notes is None


def test_async_failure_never_touches_a_session_that_has_an_order():
    tx = SimpleNamespace(session_id="cs_1", status="COMPLETED", order_id=3, shipping_info={"a": 1}, customer_notes="n")
    _handler(tx)._fail({"id": "cs_1"})
    assert tx.status == "COMPLETED" and tx.shipping_info == {"a": 1}


# ---- payment failed email ----------------------------------------------------------

from app.plugins.stripe.failure_mail import PaymentFailedMailer


def _message(**kw):
    return SimpleNamespace(**kw)


def test_failure_email_escapes_the_name_and_links_to_the_checkout():
    sent = []
    mailer = PaymentFailedMailer(sent.append, _message, "https://shop.example/", "Shop")
    mailer.send("a@b.it", "<b>Mario</b>", 12.5, "EUR")
    mail = sent[0]
    assert mail.to == "a@b.it" and "&lt;b&gt;Mario" in mail.body_html and "<b>Mario" not in mail.body_html
    assert "12.50 EUR" in mail.body_text and "https://shop.example/checkout" in mail.body_html


def _failing_handler(notify, user):
    tx = SimpleNamespace(session_id="cs_1", status="CREATED", order_id=None, shipping_info={"a": 1}, customer_notes="n",
                         user_id=7, amount=10.0, currency="EUR")
    handler = _handler(tx)
    handler._user_loader = lambda _id: user
    handler._notify_failure = notify
    return handler, tx


def test_the_customer_is_emailed_once_when_the_payment_fails():
    notify = MagicMock()
    user = SimpleNamespace(id=7, email="a@b.it")
    handler, tx = _failing_handler(notify, user)
    handler._fail({"id": "cs_1"})
    handler._fail({"id": "cs_1"})  # a replayed event: the session is already FAILED
    notify.assert_called_once_with(user, tx)


def test_a_failing_mail_server_does_not_break_the_webhook():
    handler, tx = _failing_handler(MagicMock(side_effect=RuntimeError("smtp down")), SimpleNamespace(id=7))
    handler._fail({"id": "cs_1"})
    assert tx.status == "FAILED"


def test_no_email_for_a_session_that_has_an_order():
    notify = MagicMock()
    handler, tx = _failing_handler(notify, SimpleNamespace(id=7))
    tx.order_id, tx.status = 3, "COMPLETED"
    handler._fail({"id": "cs_1"})
    notify.assert_not_called()
