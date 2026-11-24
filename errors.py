"""Stripe plugin domain errors (each declares its HTTP status, see DomainException)."""

from app.core.exceptions import DomainValidationError, PermissionDeniedError


class StripeCheckoutError(DomainValidationError):
    """The checkout cannot proceed (400). Messages are safe to show: provider details are only logged."""


class StripeSessionForbiddenError(PermissionDeniedError):
    """The payment session belongs to another account (403)."""
