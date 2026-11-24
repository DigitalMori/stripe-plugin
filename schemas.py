"""Request/response models of the Stripe plugin API."""

from typing import List, Literal, Optional

from pydantic import BaseModel, Field

from app.core.delivery_methods import DeliveryMethod
from app.schemas.order import CreateOrderItemPayload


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
    shipping_name: Optional[str] = Field(default=None, max_length=150)
    shipping_phone: Optional[str] = Field(default=None, max_length=40)
    shipping_email: Optional[str] = Field(default=None, max_length=254)
    billing_same_as_shipping: bool = True
    billing_name: Optional[str] = Field(default=None, max_length=150)
    billing_address: Optional[str] = Field(default=None, max_length=300)
    billing_city: Optional[str] = Field(default=None, max_length=120)
    billing_postal_code: Optional[str] = Field(default=None, max_length=30)
    discount_codes: Optional[List[str]] = Field(default=None, max_length=20)
    customer_notes: Optional[str] = Field(default=None, max_length=2000)
    currency: Optional[str] = Field(
        default=None, max_length=10,
        description="Currency the customer wants to pay in; honoured only when enabled by the store",
    )
    wallet: Literal["card", "google_pay"] = Field(default="card", description="Button the customer used")
    success_path: Optional[str] = Field(default=None, max_length=300)
    cancel_path: Optional[str] = Field(default=None, max_length=300)


class ConfirmStripeSessionRequest(BaseModel):
    session_id: str = Field(..., min_length=1, max_length=255, pattern=r"^[A-Za-z0-9_]+$")
