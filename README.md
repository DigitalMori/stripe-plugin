# Stripe

Card payments through Stripe Checkout.

## Local payment methods

By default the Checkout Session does not name any method: Stripe offers the ones enabled in your Stripe Dashboard
(Settings > Payment methods) that fit the order's amount, currency and the customer's country, e.g. iDEAL, Bancontact,
SEPA Direct Debit, Klarna, EPS, Przelewy24, BLIK, TWINT. Enable them there.

To restrict them, set **Allowed payment methods** in the plugin settings to a comma-separated list of Stripe method ids
(e.g. `card,ideal,bancontact`). Stripe refuses a method that is not enabled in the Dashboard or does not support the
order's currency, so keep the list empty unless you need to limit the choice.

The order shows the method the customer actually used (`Stripe · iDEAL`). Delayed methods (e.g. SEPA Direct Debit)
settle on the `checkout.session.async_payment_succeeded` webhook, so that event must be enabled on the endpoint.
Until then the customer is told the payment awaits bank confirmation and no order exists. If the bank refuses it
(`checkout.session.async_payment_failed`, enable it too) the session is closed, never becomes an order and the customer is emailed.

## Refunds
Recording a return as refunded in ZenShop refunds the customer on the original Stripe payment (converted to the currency charged; one idempotency key per return, so a retry never refunds twice). "Already refunded by hand" only records it.

## Capture on shipment (optional)
Turn on **Capture the payment when the order ships** and the card is only authorized at checkout: the order is created with the money held, **shipping the order captures it**, and cancelling it releases the authorization (the customer is never charged). Capturing happens in the core when the order moves to *shipped* or *completed*; if Stripe refuses it (typically the authorization lapsed, about 7 days for cards) the order is **not** shipped and staff see why: cancel it and ask the customer to pay again.

- Only payment methods that support manual capture are offered at checkout.
- The plugin cannot be disabled or uninstalled while authorized payments wait for their shipment.
- Payments taken before the setting was turned on are unaffected, and so are wallet (Google Pay) payments.

