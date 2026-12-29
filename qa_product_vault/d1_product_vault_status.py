"""Product-side D1 setup status. No HTTP route and no provisioning authority.

Only a verified native, current session can obtain coarse setup guidance for
its own account. The existing D1 birth and inventory records are evidence
for status/recovery only, never evidence of a fresh browser or vault rights.
"""
from enum import Enum
from django.conf import settings
from django.db import DatabaseError, transaction
from core.models import (
    BasePatientProfile, D1AccountBirth, D1VaultInventory,
    D1ProvisionOperation, D1WebAuthnCredential,
)
from core.native_auth import NativeTokenError, decode_native_identity, verify_native_token


class ProductVaultSetupStatus(str, Enum):
    UNAVAILABLE = "unavailable"
    RECOVERY_REQUIRED = "recovery_required"
    VERIFICATION_REQUIRED = "verification_required"


def product_vault_setup_status(*, native_token, origin):
    """Internal status boundary. Never returns identifiers, data or a grant."""
    configured_origin = getattr(settings, "IAMINA_D1_WEB_ORIGIN", None)
    if (getattr(settings, "IAMINA_D1_HTTP_MODE", None) != "admission"
            or not isinstance(configured_origin, str)
            or not configured_origin or origin != configured_origin):
        return ProductVaultSetupStatus.UNAVAILABLE
    try:
        identity = decode_native_identity(native_token, require_session=True)
        owner = verify_native_token(native_token)
        if owner.pk != identity.user_id:
            return ProductVaultSetupStatus.UNAVAILABLE
        with transaction.atomic():
            # Existing verified identity and token generation are locked only
            # to make this status snapshot coherent. No row is written.
            profile = BasePatientProfile.objects.select_for_update().filter(
                patient_id=identity.user_id,
                auth_token_version=identity.version,
                patient__is_active=True).first()
            if profile is None:
                return ProductVaultSetupStatus.UNAVAILABLE
            birth = D1AccountBirth.objects.select_for_update().filter(
                owner_id=identity.user_id).first()
            inventory = D1VaultInventory.objects.select_for_update().filter(
                owner_id=identity.user_id).first()
            # These are negative/ambiguity checks, not fresh-vault proof.
            if (birth is None or birth.held or birth.provision_started
                    or birth.profile_anchor != profile.pk
                    or birth.origin != configured_origin
                    or (inventory is not None and
                        inventory.state != D1VaultInventory.State.UNKNOWN)):
                return ProductVaultSetupStatus.RECOVERY_REQUIRED
            # Existing qualification activity or a credential is not reusable
            # product provisioning evidence; preserve and refuse to infer.
            if (D1ProvisionOperation.objects.filter(owner_id=identity.user_id).exists()
                    or D1WebAuthnCredential.objects.filter(owner_id=identity.user_id).exists()):
                return ProductVaultSetupStatus.RECOVERY_REQUIRED
            return ProductVaultSetupStatus.VERIFICATION_REQUIRED
    except (NativeTokenError, DatabaseError, ValueError, TypeError):
        return ProductVaultSetupStatus.UNAVAILABLE
