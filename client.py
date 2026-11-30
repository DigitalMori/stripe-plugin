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
# Rounding the charge quote must use so that the quoted amount is exactly what Stripe charges.
STRIPE_DECIMALS: Mapping[str, int] = {
    **{code: 0 for code in STRIPE_ZERO_DECIMAL},
    **{code: 0 for code in _STRIPE_WHOLE_UNITS_AS_TWO_DECIMAL},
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
        self.publishable_key = (publishable_key or "").strip()
        self.webhook_secret = (webhook_secret or "").strip()
        self._api_base = api_base.rstrip("/")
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
        return "live" if "_live_" in self.secret_key else "test"

    def _request(self, method: str, path: str, form: Optional[Mapping[str, Any]] = None, idempotency_key: Optional[str] = None) -> Dict[str, Any]:
        headers = {"Authorization": f"Bearer {self.secret_key}", "Stripe-Version": "2024-06-20"}
        if idempotency_key:
            headers["Idempotency-Key"] = idempotency_key
        try:
            with httpx.Client(timeout=self._timeout, transport=self._transport) as client:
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
            raise StripeAPIError(
                f"Stripe API error (HTTP {response.status_code}): {(error or {}).get('message', response.text)}",
                status_code=response.status_code,
                details=error or {},
            )
        return body

    def create_checkout_session(self, params: Mapping[str, Any], idempotency_key: Optional[str] = None) -> Dict[str, Any]:
        return self._request("POST", "/checkout/sessions", params, idempotency_key=idempotency_key)

    def retrieve_checkout_session(self, session_id: str) -> Dict[str, Any]:
        from urllib.parse import quote
        return self._request("GET", f"/checkout/sessions/{quote(session_id, safe='')}")

    def create_payment_intent(self, params: Mapping[str, Any], idempotency_key: Optional[str] = None) -> Dict[str, Any]:
        return self._request("POST", "/payment_intents", params, idempotency_key=idempotency_key)

    def retrieve_payment_intent(self, payment_intent_id: str) -> Dict[str, Any]:
        from urllib.parse import quote
        return self._request("GET", f"/payment_intents/{quote(payment_intent_id, safe='')}")

    def create_refund(
        self, payment_intent: str, amount_units: Optional[int] = None, idempotency_key: Optional[str] = None,
    ) -> Dict[str, Any]:
        params: Dict[str, Any] = {"payment_intent": payment_intent}
        if amount_units:
            params["amount"] = amount_units
        return self._request("POST", "/refunds", params, idempotency_key=idempotency_key)

    def construct_event(
        self, payload: bytes, signature_header: str, clock: Callable[[], float] = time.time,
        tolerance: int = WEBHOOK_TOLERANCE_SECONDS,
    ) -> Dict[str, Any]:
        """Verify the ``Stripe-Signature`` header (HMAC-SHA256 of ``t.payload``) and parse the event."""
        if not self.webhook_secret:
            raise StripeSignatureError("Stripe webhook secret not configured")
        timestamp, signatures = None, []
        for part in (signature_header or "").split(","):
            key, _, value = part.strip().partition("=")
            if key == "t":
                timestamp = value
            elif key == "v1":
                signatures.append(value)
        if not timestamp or not timestamp.isdigit() or not signatures:
            raise StripeSignatureError("Malformed Stripe-Signature header")
        signed = f"{timestamp}.".encode() + payload
        expected = hmac.new(self.webhook_secret.encode(), signed, hashlib.sha256).hexdigest()
        if not any(hmac.compare_digest(expected, sig) for sig in signatures):
            raise StripeSignatureError("Stripe signature mismatch")
        if abs(clock() - int(timestamp)) > tolerance:
            raise StripeSignatureError("Stripe webhook timestamp outside the tolerance window")
        try:
            return json.loads(payload)
        except ValueError as exc:
            raise StripeSignatureError("Stripe webhook payload is not valid JSON") from exc


def stripe_client_from_settings(settings_orm: Any) -> StripeClient:
    """Build a StripeClient from the plugin fields stored in the store ``extra_settings``."""
    from app.core.security import decrypt_field

    extra = getattr(settings_orm, "extra_settings", None) or {}
    return StripeClient(
        secret_key=decrypt_field(extra.get("stripe_secret_key", "")) or "",
        publishable_key=extra.get("stripe_public_key", "") or "",
        webhook_secret=decrypt_field(extra.get("stripe_webhook_secret", "")) or "",
    )
