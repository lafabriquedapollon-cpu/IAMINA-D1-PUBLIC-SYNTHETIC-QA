"""Product setup request journal, no issuance or vault access.

No external route is mounted. An explicit user action can record the request
for its own authenticated native account. The independent product verification
service is still required, and must never treat this journal as authority.
"""
from enum import Enum
from django.conf import settings
from django.db import DatabaseError, transaction
from core.models import BasePatientProfile, D1AccountBirth, D1ProductSetupJournal
from core.native_auth import NativeTokenError, decode_native_identity, verify_native_token
from core.d1_product_vault_status import product_vault_setup_status, ProductVaultSetupStatus


class ProductSetupRequestStatus(str, Enum):
    UNAVAILABLE = "unavailable"
    RECOVERY_REQUIRED = "recovery_required"
    PENDING_VERIFICATION = "pending_verification"
    CANCELLED = "cancelled"


def _context(native_token, origin):
    configured = getattr(settings, "IAMINA_D1_WEB_ORIGIN", None)
    if (getattr(settings, "IAMINA_D1_HTTP_MODE", None) != "admission"
            or not isinstance(configured, str) or not configured or origin != configured):
        return None
    identity = decode_native_identity(native_token, require_session=True)
    if verify_native_token(native_token).pk != identity.user_id:
        return None
    profile = BasePatientProfile.objects.select_for_update().filter(
        patient_id=identity.user_id, auth_token_version=identity.version,
        patient__is_active=True).first()
    birth = D1AccountBirth.objects.select_for_update().filter(
        owner_id=identity.user_id).first()
    if profile is None or birth is None:
        return None
    return identity, profile, birth


def _matches(row, identity, profile, birth, origin):
    return (row.owner_id == identity.user_id and row.profile_anchor == profile.pk
            and row.birth_anchor == birth.pk and row.origin == origin
            and row.auth_version == identity.version)


def product_setup_request(*, native_token, origin, action):
    """Begin/inspect/cancel metadata only; no implicit reset or provision."""
    if type(action) is not str or action not in {"begin", "inspect", "cancel"}:
        return ProductSetupRequestStatus.UNAVAILABLE
    try:
        with transaction.atomic():
            context = _context(native_token, origin)
            if context is None:
                return ProductSetupRequestStatus.UNAVAILABLE
            identity, profile, birth = context
            row = D1ProductSetupJournal.objects.select_for_update().filter(
                owner_id=identity.user_id).first()
            # An explicit cancellation can only retire existing metadata for
            # the same current native binding. It never creates or reopens it,
            # even when the credential has since been enrolled.
            if action == "cancel":
                if row is None:
                    return ProductSetupRequestStatus.UNAVAILABLE
                if not _matches(row, identity, profile, birth, origin):
                    return ProductSetupRequestStatus.RECOVERY_REQUIRED
                if row.state == row.State.CANCELLED:
                    return ProductSetupRequestStatus.CANCELLED
                if row.state != row.State.PENDING:
                    return ProductSetupRequestStatus.RECOVERY_REQUIRED
                row.state = row.State.CANCELLED
                row.save(update_fields=["state", "updated_at"])
                return ProductSetupRequestStatus.CANCELLED
            # The product status check uses the same native identity and
            # existing DB evidence; neither it nor this request grants access.
            status = product_vault_setup_status(native_token=native_token, origin=origin)
            if status is ProductVaultSetupStatus.UNAVAILABLE:
                return ProductSetupRequestStatus.UNAVAILABLE
            if status is not ProductVaultSetupStatus.VERIFICATION_REQUIRED:
                return ProductSetupRequestStatus.RECOVERY_REQUIRED
            if row is None:
                if action != "begin":
                    return ProductSetupRequestStatus.UNAVAILABLE
                row = D1ProductSetupJournal.objects.create(
                    owner_id=identity.user_id, profile_anchor=profile.pk,
                    birth_anchor=birth.pk, origin=origin,
                    auth_version=identity.version)
            if not _matches(row, identity, profile, birth, origin):
                return ProductSetupRequestStatus.RECOVERY_REQUIRED
            if row.state == row.State.CANCELLED:
                return ProductSetupRequestStatus.CANCELLED
            if row.state != row.State.PENDING:
                return ProductSetupRequestStatus.RECOVERY_REQUIRED
            return ProductSetupRequestStatus.PENDING_VERIFICATION
    except (NativeTokenError, DatabaseError, ValueError, TypeError):
        return ProductSetupRequestStatus.UNAVAILABLE
