"""Minimal Stripe REST client (Checkout Sessions + webhook signatures) over httpx.

Stripe expresses amounts as integers in the currency's smallest unit; ``stripe_unit_amount`` is
the single place where a decimal amount becomes that integer (zero-decimal and special cases).
"""

import hashlib
import hmac
import json
import logging
import time
from decimal import Decimal
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

import httpx
from urllib.parse import urlencode

from app.core.currencies import get_currency

logger = logging.getLogger(__name__)

STRIPE_API_BASE = "https://api.stripe.com/v1"

# docs.stripe.com/currencies#zero-decimal (only those the store can charge in are relevant).
STRIPE_ZERO_DECIMAL = frozenset({
    "BIF", "CLP", "DJF", "GNF", "JPY", "KMF", "KRW", "MGA", "PYG", "RWF", "UGX", "VND", "VUV", "XAF", "XOF", "XPF",
})
# docs.stripe.com/currencies#special-cases: ISK is charged in whole units but sent as two-decimal.
_STRIPE_WHOLE_UNITS_AS_TWO_DECIMAL = frozenset({"ISK"})
# docs.stripe.com/currencies#three-decimal: sent with 3 decimals, but the last digit must be 0.
_STRIPE_THREE_DECIMAL = frozenset({"BHD", "JOD", "KWD", "OMR", "TND"})
# Rounding the charge quote must use so that the quoted amount is exactly what Stripe charges
# (and fits the Numeric(12, 2) snapshot columns).
STRIPE_DECIMALS: Mapping[str, int] = {
    **{code: 0 for code in STRIPE_ZERO_DECIMAL},
    **{code: 0 for code in _STRIPE_WHOLE_UNITS_AS_TWO_DECIMAL},
    **{code: 2 for code in _STRIPE_THREE_DECIMAL},
}
WEBHOOK_TOLERANCE_SECONDS = 300


class StripeAPIError(Exception):
    def __init__(self, message: str, status_code: Optional[int] = None, details: Optional[Dict[str, Any]] = None):
        super().__init__(message)
        self.status_code = status_code
        self.details = details or {}


class StripeSignatureError(Exception):
    """The webhook payload is not signed by Stripe with the configured endpoint secret."""


def stripe_exponent(currency: str) -> int:
    code = (currency or "").upper()
    if code in STRIPE_ZERO_DECIMAL:
        return 0
    if code in _STRIPE_WHOLE_UNITS_AS_TWO_DECIMAL:
        return 2
    if code in _STRIPE_THREE_DECIMAL:
        return 3
    return get_currency(code).minor_units


def stripe_unit_amount(amount: Any, currency: str) -> int:
    """Integer amount in Stripe's smallest unit for ``currency`` (12.50 EUR -> 1250, 1250 JPY -> 1250)."""
    return int((Decimal(str(amount)).scaleb(stripe_exponent(currency))).to_integral_value())


def stripe_amount_from_units(units: int, currency: str) -> Decimal:
    return Decimal(int(units)).scaleb(-stripe_exponent(currency))


def _flatten(data: Mapping[str, Any], prefix: str = "") -> List[Tuple[str, str]]:
    """Stripe form encoding: nested dicts/lists become ``a[b][0][c]=v`` pairs."""
    pairs: List[Tuple[str, str]] = []
    for key, value in data.items():
        name = f"{prefix}[{key}]" if prefix else str(key)
        if value is None:
            continue
        if isinstance(value, Mapping):
            pairs.extend(_flatten(value, name))
        elif isinstance(value, (list, tuple)):
            for index, item in enumerate(value):
                item_name = f"{name}[{index}]"
                if isinstance(item, Mapping):
                    pairs.extend(_flatten(item, item_name))
                else:
                    pairs.append((item_name, str(item)))
        elif isinstance(value, bool):
            pairs.append((name, "true" if value else "false"))
        else:
            pairs.append((name, str(value)))
    return pairs


_SAFE_ERROR_FIELDS = ("type", "code", "param", "decline_code")
_EXPAND_SESSION_CHARGE = urlencode([("expand[]", "payment_intent.latest_charge")])
_EXPAND_INTENT_CHARGE = urlencode([("expand[]", "latest_charge")])


def sanitize_stripe_error(details: Optional[Mapping[str, Any]]) -> Dict[str, Any]:
    """Return only non-sensitive Stripe error metadata safe for application logs."""
    if not isinstance(details, Mapping):
        return {}
    return {k: details[k] for k in _SAFE_ERROR_FIELDS if details.get(k) is not None}


class StripeClient:
    def __init__(
        self,
        secret_key: str = "",
        publishable_key: str = "",
        webhook_secret: str = "",
        api_base: str = STRIPE_API_BASE,
        timeout: float = 15.0,
        transport: Optional[httpx.BaseTransport] = None,
    ):
        self.secret_key = (secret_key or "").strip()
        raw_pk = (publishable_key or "").strip()
        validated_pk = raw_pk if raw_pk.startswith("pk_") else ""
        if validated_pk and self.is_configured:
            if self.environment == "live" and not validated_pk.startswith("pk_live_"):
                logger.warning("Ignoring publishable_key that does not match live secret_key environment.")
                validated_pk = ""
            elif self.environment == "test" and validated_pk.startswith("pk_live_"):
                logger.warning("Ignoring live publishable_key paired with test secret_key.")
                validated_pk = ""
        self.publishable_key = validated_pk
        self.webhook_secret = (webhook_secret or "").strip()
        normalized_base = api_base.rstrip("/")
        if transport is None and not normalized_base.startswith("https://"):
            raise ValueError("Stripe API base URL must use HTTPS.")
        self._api_base = normalized_base
        self._timeout = timeout
        self._transport = transport

    @property
    def is_configured(self) -> bool:
        return self.secret_key.startswith(("sk_", "rk_"))

    @property
    def is_webhook_configured(self) -> bool:
        return self.is_configured and bool(self.webhook_secret)

    @property
    def environment(self) -> str:
        return "live" if self.secret_key.startswith(("sk_live_", "rk_live_")) else "test"

    def _request(self, method: str, path: str, form: Optional[Mapping[str, Any]] = None, idempotency_key: Optional[str] = None) -> Dict[str, Any]:
        if not self.is_configured:
            raise StripeAPIError("Stripe secret key is not configured.")
        headers = {"Authorization": f"Bearer {self.secret_key}", "Stripe-Version": "2024-06-20"}
        if idempotency_key:
            headers["Idempotency-Key"] = idempotency_key
        try:
            with httpx.Client(timeout=self._timeout, transport=self._transport, follow_redirects=False) as client:
                # Encoded here: httpx >= 0.28 takes a list of pairs passed as ``data`` for a byte stream.
                pairs = _flatten(form or {})
                if pairs:
                    headers["Content-Type"] = "application/x-www-form-urlencoded"
                response = client.request(
                    method, f"{self._api_base}{path}", headers=headers,
                    content=urlencode(pairs).encode("ascii") if pairs else None,
                )
        except Exception as exc:
            raise StripeAPIError(f"Network error while calling Stripe: {exc}")
        try:
            body = response.json()
        except ValueError:
            body = {}
        if response.status_code >= 400:
            error = body.get("error") if isinstance(body, dict) else None
            safe_message = (error or {}).get("message") if isinstance(error, dict) else None
            raise StripeAPIError(
                f"Stripe API error (HTTP {response.status_code}): {safe_message or 'Unexpected error response'}",
                status_code=response.status_code,
                details=error if isinstance(error, dict) else {},
            )
        return body

    def create_checkout_session(self, params: Mapping[str, Any], idempotency_key: Optional[str] = None) -> Dict[str, Any]:
        return self._request("POST", "/checkout/sessions", params, idempotency_key=idempotency_key)

    def retrieve_checkout_session(self, session_id: str) -> Dict[str, Any]:
        """The session with its PaymentIntent and latest charge expanded (refunds and disputes are visible)."""
        from urllib.parse import quote
        return self._request(
            "GET", f"/checkout/sessions/{quote(session_id, safe='')}?{_EXPAND_SESSION_CHARGE}",
        )

    def create_payment_intent(self, params: Mapping[str, Any], idempotency_key: Optional[str] = None) -> Dict[str, Any]:
        return self._request("POST", "/payment_intents", params, idempotency_key=idempotency_key)

    def retrieve_payment_intent(self, payment_intent_id: str) -> Dict[str, Any]:
        """The PaymentIntent with its latest charge expanded (refunds and disputes are visible)."""
        from urllib.parse import quote
        return self._request("GET", f"/payment_intents/{quote(payment_intent_id, safe='')}?{_EXPAND_INTENT_CHARGE}")

    def retrieve_charge(self, charge_id: str) -> Dict[str, Any]:
        """The charge as Stripe holds it now (refund state included)."""
        from urllib.parse import quote
        return self._request("GET", f"/charges/{quote(charge_id, safe='')}")

    def retrieve_dispute(self, dispute_id: str) -> Dict[str, Any]:
        """The dispute as Stripe holds it now (its charge and PaymentIntent)."""
        from urllib.parse import quote
        return self._request("GET", f"/disputes/{quote(dispute_id, safe='')}")

    def capture_payment_intent(self, payment_intent_id: str, idempotency_key: Optional[str] = None) -> Dict[str, Any]:
        """Take the whole authorized amount of a PaymentIntent held with manual capture."""
        from urllib.parse import quote
        return self._request(
            "POST", f"/payment_intents/{quote(payment_intent_id, safe='')}/capture", {}, idempotency_key=idempotency_key,
        )

    def cancel_payment_intent(self, payment_intent_id: str, idempotency_key: Optional[str] = None) -> Dict[str, Any]:
        from urllib.parse import quote
        return self._request(
            "POST", f"/payment_intents/{quote(payment_intent_id, safe='')}/cancel", {}, idempotency_key=idempotency_key,
        )

    def create_refund(
        self, payment_intent: str, amount_units: Optional[int] = None, idempotency_key: Optional[str] = None,
    ) -> Dict[str, Any]:
        params: Dict[str, Any] = {"payment_intent": payment_intent}
        if amount_units is not None:
            if isinstance(amount_units, bool) or not isinstance(amount_units, int) or amount_units <= 0:
                raise ValueError("Refund amount_units must be a positive integer.")
            params["amount"] = amount_units
        return self._request("POST", "/refunds", params, idempotency_key=idempotency_key)

    def construct_event(
        self, payload: bytes, signature_header: str, clock: Callable[[], float] = time.time,
        tolerance: int = WEBHOOK_TOLERANCE_SECONDS,
    ) -> Dict[str, Any]:
        """Verify the ``Stripe-Signature`` header (HMAC-SHA256 of ``t.payload``) and parse the event."""
        if not self.webhook_secret:
            raise StripeSignatureError("Stripe webhook secret not configured")
        if not signature_header or len(signature_header) > 4096:
            raise StripeSignatureError("Malformed Stripe-Signature header")
        timestamp, signatures = None, []
        for part in signature_header.split(","):
            key, _, value = part.strip().partition("=")
            if key == "t":
                if timestamp is not None:
                    raise StripeSignatureError("Malformed Stripe-Signature header")
                timestamp = value
            elif key == "v1":
                signatures.append(value)
                if len(signatures) > 10:
                    raise StripeSignatureError("Malformed Stripe-Signature header")
        if not timestamp or not timestamp.isascii() or not timestamp.isdigit() or len(timestamp) > 15 or not signatures:
            raise StripeSignatureError("Malformed Stripe-Signature header")
        signed = f"{timestamp}.".encode() + payload
        expected = hmac.new(self.webhook_secret.encode(), signed, hashlib.sha256).hexdigest()
        # compare_digest raises TypeError on non-ASCII str: such a signature can never match anyway.
        if not any(sig.isascii() and hmac.compare_digest(expected, sig) for sig in signatures):
            raise StripeSignatureError("Stripe signature mismatch")
        if abs(clock() - int(timestamp)) > tolerance:
            raise StripeSignatureError("Stripe webhook timestamp outside the tolerance window")
        try:
            parsed = json.loads(payload)
        except ValueError as exc:
            raise StripeSignatureError("Stripe webhook payload is not valid JSON") from exc
        if not isinstance(parsed, dict):
            raise StripeSignatureError("Stripe webhook payload must be a JSON object")
        return parsed


def usable_secret_key(secret_key: str, app_settings: Any = None) -> str:
    """The secret key this deployment may charge with.

    A production store never takes test-mode payments: test cards are public, so anyone could pay with
    them and receive real goods. There a test key counts as not configured ("").
    """
    key = (secret_key or "").strip()
    if not key.startswith(("sk_", "rk_")) or key.startswith(("sk_live_", "rk_live_")):
        return key
    if app_settings is None:
        from app.core.config import settings as app_settings
    if bool(getattr(app_settings, "is_production", False)):
        logger.error("Stripe has a test-mode secret key on a production store: card payments are disabled.")
        return ""
    return key


def build_stripe_client(extra: Mapping[str, Any], app_settings: Any = None) -> StripeClient:
    """A StripeClient for the decrypted plugin fields ``extra`` of the store settings."""
    return StripeClient(
        secret_key=usable_secret_key(str(extra.get("stripe_secret_key") or ""), app_settings),
        publishable_key=str(extra.get("stripe_public_key") or ""),
        webhook_secret=str(extra.get("stripe_webhook_secret") or ""),
    )


def stripe_client_from_settings(settings_orm: Any, app_settings: Any = None) -> StripeClient:
    """Build a StripeClient from the plugin fields stored in the store ``extra_settings``."""
    from app.core.security import decrypt_field

    extra = dict(getattr(settings_orm, "extra_settings", None) or {})
    extra["stripe_secret_key"] = decrypt_field(extra.get("stripe_secret_key", "")) or ""
    extra["stripe_webhook_secret"] = decrypt_field(extra.get("stripe_webhook_secret", "")) or ""
    return build_stripe_client(extra, app_settings)
