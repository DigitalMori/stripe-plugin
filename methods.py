"""Stripe payment methods: the optional allow-list of a store and the label of the method a customer paid with."""

import re
from typing import Any, Dict, List, Optional

PREFIX = "Stripe"
SETTING_KEY = "stripe_payment_methods"
CAPTURE_ON_SHIPMENT_KEY = "stripe_capture_on_shipment"
_METHOD_ID = re.compile(r"^[a-z][a-z0-9_]{1,39}$")
MAX_METHODS = 20

METHOD_LABELS = {
    "card": "Card", "ideal": "iDEAL", "bancontact": "Bancontact", "sepa_debit": "SEPA Direct Debit", "klarna": "Klarna",
    "eps": "EPS", "p24": "Przelewy24", "blik": "BLIK", "twint": "TWINT", "link": "Link", "paypal": "PayPal",
    "giropay": "giropay", "sofort": "Sofort", "multibanco": "Multibanco", "mb_way": "MB WAY", "swish": "Swish",
    "mobilepay": "MobilePay", "payconiq": "Payconiq", "satispay": "Satispay", "revolut_pay": "Revolut Pay",
    "amazon_pay": "Amazon Pay", "afterpay_clearpay": "Afterpay", "bizum": "Bizum", "pay_by_bank": "Pay by Bank",
}


def parse_methods(raw: Any) -> List[str]:
    """Valid Stripe method ids of a comma/space separated setting, de-duplicated and in order; junk is dropped."""
    found: List[str] = []
    for token in re.split(r"[,\s;]+", str(raw or "").lower()):
        if _METHOD_ID.match(token) and token not in found:
            found.append(token)
    return found[:MAX_METHODS]


def capture_on_shipment_enabled(extra_settings: Any) -> bool:
    """True when the store only authorizes cards at checkout and captures them when the order ships."""
    value = (extra_settings or {}).get(CAPTURE_ON_SHIPMENT_KEY)
    return value is True or str(value).strip().lower() in ("1", "true", "on", "yes")


def method_label(method: Optional[str]) -> str:
    """``Stripe · iDEAL`` for a method id, plain ``Stripe`` when Stripe did not say."""
    code = (method or "").strip().lower()
    if not _METHOD_ID.match(code):
        return PREFIX
    return f"{PREFIX} · {METHOD_LABELS.get(code, code.replace('_', ' ').title())}"


def paid_method_type(session: Dict[str, Any]) -> Optional[str]:
    """The method a paid, expanded Checkout Session was settled with (from its latest charge), if known."""
    intent = session.get("payment_intent")
    charge = intent.get("latest_charge") if isinstance(intent, dict) else None
    details = charge.get("payment_method_details") if isinstance(charge, dict) else None
    kind = details.get("type") if isinstance(details, dict) else None
    return kind if isinstance(kind, str) else None
