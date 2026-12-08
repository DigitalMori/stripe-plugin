# ZenShop Stripe plugin

Stripe payments for [ZenShop](https://github.com/DigitalMori/ZenShop): hosted Stripe Checkout for cards and wallets, charged in the store's currency. It also charges Google Pay tokens for the [Google Pay plugin](https://github.com/DigitalMori/google-pay-plugin).

## Settings

| Setting | Meaning |
|---|---|
| Stripe Public Key | Publishable key (`pk_test_...` or `pk_live_...`). |
| Stripe Secret Key | Secret key (`sk_test_...` or `sk_live_...`). The key decides between test and live. |
| Stripe Webhook Signing Secret | Signing secret (`whsec_...`) of the webhook endpoint. |

## Webhook

Subscribe the endpoint `/api/v1/plugins/stripe/webhook` to `checkout.session.completed`, `checkout.session.async_payment_succeeded`, `checkout.session.expired`, `payment_intent.succeeded`, `charge.refunded` and `charge.dispute.created`. Events are only notifications: before money becomes an order, the session or PaymentIntent is read again from the Stripe API.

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

## Payment rules

- The amount is computed server-side from the cart.
- An order is created only for a paid payment whose amount and currency match the snapshot, and only once, whether the browser or the webhook arrives first.
- A customer with a payment that has neither an order nor a refund cannot be deleted.
- The plugin cannot be disabled or uninstalled while payments still depend on it.
- Simulated payments (Stripe not configured) need the core flag `ALLOW_PAYMENT_SIMULATION=true` in a development or test environment.

The server-side Google Pay token flow still has to be verified in Stripe's test mode before production (see the notes in `wallet.py`).

## API

Under `/api/v1/plugins/stripe`:

| Endpoint | Purpose |
|---|---|
| `GET /config` | Public configuration. |
| `POST /create-session` | Start a Checkout payment (signed-in customer). |
| `POST /confirm` | Verify a paid session and place the order. |
| `POST /webhook` | Signed Stripe events. |

## Install

Install it from the ZenShop Workshop, or copy this repository to `app/plugins/stripe` of a ZenShop checkout.

## Release

`.github/workflows/release.yml` publishes a release when `version` in `plugin.py` has no `vX.Y.Z` tag yet: it runs the tests against the ZenShop core (the `ZENSHOP_CORE_TOKEN` secret, read-only access to the private core repository, is required), then creates the tag and the GitHub release. Bump `version` and push to `main` to release; then import the tag from the ZenShop Workshop dashboard.

## Tests

The tests in `tests/` use ZenShop's fixtures: copy this repository to `app/plugins/stripe` of a ZenShop checkout (a copy, not a symlink: the core refuses plugin folders outside `app/plugins`), then run from the ZenShop folder:

```bash
ENVIRONMENT=development python -m pytest -p tests.conftest <path to this repository>/tests
```

## License

GNU Affero General Public License v3.0 (see [LICENSE](LICENSE)), the same as ZenShop.
