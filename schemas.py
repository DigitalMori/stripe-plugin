"""Request/response models of the Stripe plugin API."""

import re
from typing import Annotated, List, Literal, Optional

from pydantic import BaseModel, Field, field_validator

from app.core.delivery_methods import DeliveryMethod
from app.schemas.order import CreateOrderItemPayload, iso_country_or_none


class StripeConfigResponse(BaseModel):
    is_configured: bool
    publishable_key: str
    environment: str
    currency: str


class CreateStripeSessionRequest(BaseModel):
    items: List[CreateOrderItemPayload] = Field(..., min_length=1, max_length=200)
    delivery_method: Optional[DeliveryMethod] = None
    shipping_address: Optional[str] = Field(default=None, max_length=300)
    shipping_city: Optional[str] = Field(default=None, max_length=120)
    shipping_postal_code: Optional[str] = Field(default=None, max_length=30)
    shipping_country: Optional[str] = Field(default=None, description="ISO 3166-1 alpha-2: decides the VAT country")
    shipping_name: Optional[str] = Field(default=None, max_length=150)
    shipping_phone: Optional[str] = Field(default=None, max_length=40)
    shipping_email: Optional[str] = Field(default=None, max_length=254)
    billing_same_as_shipping: bool = True
    billing_name: Optional[str] = Field(default=None, max_length=150)
    billing_address: Optional[str] = Field(default=None, max_length=300)
    billing_city: Optional[str] = Field(default=None, max_length=120)
    billing_postal_code: Optional[str] = Field(default=None, max_length=30)
    billing_country: Optional[str] = Field(default=None, description="ISO 3166-1 alpha-2 (default: shipping)")
    discount_codes: Optional[List[Annotated[str, Field(max_length=64)]]] = Field(default=None, max_length=20)
    customer_notes: Optional[str] = Field(default=None, max_length=2000)
    currency: Optional[str] = Field(
        default=None, max_length=10,
        description="Currency the customer wants to pay in; honoured only when enabled by the store",
    )
    wallet: Literal["card", "google_pay"] = Field(default="card", description="Button the customer used")
    locale: Optional[str] = Field(default=None, max_length=10, description="Checkout UI locale (e.g. it, de, fr, es, en)")
    success_path: Optional[str] = Field(default=None, max_length=300)
    cancel_path: Optional[str] = Field(default=None, max_length=300)

    @field_validator("shipping_country", "billing_country", mode="before")
    @classmethod
    def _iso_country(cls, value):
        return iso_country_or_none(value)

    @field_validator("shipping_email", mode="before")
    @classmethod
    def _valid_email(cls, value):
        if value is None or (isinstance(value, str) and not value.strip()):
            return None
        email = str(value).strip()
        if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email):
            raise ValueError("Invalid shipping_email format")
        return email


class ConfirmStripeSessionRequest(BaseModel):
    session_id: str = Field(..., min_length=1, max_length=255, pattern=r"^[A-Za-z0-9_]+$")
