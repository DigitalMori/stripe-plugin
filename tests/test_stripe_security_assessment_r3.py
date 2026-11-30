"""Regression tests for the R3 assessment on the Stripe plugin."""

from datetime import timedelta


def _session(db, user_id, sid, status, age=timedelta(0)):
    from app.core.utils import utc_now
    from app.plugins.stripe.models import StripeCheckoutSessionORM

    row = StripeCheckoutSessionORM(
        session_id=sid, user_id=user_id, amount=10, currency="EUR", base_amount=10, base_currency="EUR",
        exchange_rate=1, status=status, cart_items=[], payment_intent_id=f"pi_{sid}" if status != "CREATED" else None,
        created_at=utc_now() - age,
    )
    db.add(row)
    return row


def test_r3_05_stripe_cannot_be_removed_while_payments_depend_on_it(db_session):
    from app.db.models import UserORM
    from app.plugins.stripe.models import StripeCheckoutSessionORM
    from app.plugins.stripe.plugin import StripePlugin

    user = db_session.query(UserORM).first()
    _session(db_session, user.id, "cs_r305_done", "COMPLETED")
    _session(db_session, user.id, "cs_r305_old", "CREATED", age=timedelta(hours=3))  # expired long ago
    db_session.commit()
    assert StripePlugin().removal_blockers(db_session) == []

    _session(db_session, user.id, "cs_r305_paid", "PAID")
    _session(db_session, user.id, "cs_r305_live", "CREATED", age=timedelta(minutes=10))
    db_session.commit()
    reasons = StripePlugin().removal_blockers(db_session)
    assert any("pi_cs_r305_paid" in r for r in reasons)
    assert any("1 Stripe payment(s) started" in r for r in reasons)

    db_session.query(StripeCheckoutSessionORM).filter(StripeCheckoutSessionORM.session_id.like("cs_r305_%")).delete(synchronize_session=False)
    db_session.commit()
