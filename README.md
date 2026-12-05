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
