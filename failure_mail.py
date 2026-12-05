"""The email a customer gets when a delayed payment (e.g. SEPA debit) is refused by the bank (SRP: building and sending)."""

from html import escape
from typing import Any, Callable, Optional

from app.core.i18n import get_translator


class PaymentFailedMailer:
    def __init__(self, deliver: Callable[[Any], None], message_factory: Callable[..., Any], base_url: str, store_name: str):
        self._deliver, self._message = deliver, message_factory
        self._checkout_url = f"{base_url.rstrip('/')}/checkout"
        self._store = store_name or "ZenShop"

    def build(self, to: str, name: str, amount: float, currency: str, locale: Optional[str] = None) -> Any:
        t = get_translator(locale) if locale else (lambda text: text)
        subject = t("Your payment could not be completed")
        greeting = t("Hi {name},").replace("{name}", escape(name or ""))
        body = t("Your bank did not complete the payment of {amount}, so your order was not placed. Nothing has been charged.")
        body = body.replace("{amount}", f"{amount:.2f} {currency}")
        retry = t("Place your order again")
        html = (
            f'<div style="font-family:Arial,sans-serif;max-width:560px;margin:auto;color:#0f172a">'
            f'<h2>{escape(self._store)}</h2><p>{greeting}</p><p>{escape(body)}</p>'
            f'<p><a href="{escape(self._checkout_url, quote=True)}" style="background:#32c6a5;color:#fff;padding:12px 24px;'
            f'border-radius:8px;text-decoration:none;display:inline-block">{escape(retry)}</a></p></div>'
        )
        text = "\n".join([t("Hi {name},").replace("{name}", name or ""), body, f"{retry}: {self._checkout_url}"])
        return self._message(to=to, subject=subject, body_text=text, body_html=html)

    def send(self, to: str, name: str, amount: float, currency: str, locale: Optional[str] = None) -> None:
        self._deliver(self.build(to, name, amount, currency, locale))
