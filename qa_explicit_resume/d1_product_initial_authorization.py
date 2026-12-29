"""Distinct official native initial authorization, source candidate.

The verified product ceremony and birth consumption share the existing
native transaction. The server records only initial consumption. There is
no local-storage attestation, clinical lease, renewal or reset endpoint.
"""
from dataclasses import dataclass
import hashlib

from django.contrib.auth import get_user_model
from django.contrib.auth.hashers import check_password
from django.conf import settings
from django.db import connection
from core.d1_webauthn_identity import (
    _begin, _finish, _product_initial_enabled, _require, _current, _run, _now,
)
from core.models import (
    BasePatientProfile, D1AccountBirth, D1ProductInitialConsumption,
    D1ProductSetupJournal, D1ProvisionOperation, D1VaultInventory,
    D1WebAuthnCredential, D1WebAuthnCeremony,
)

from core.d1_session_proof import _session_digest
from core.d1_webauthn_verifier import WebAuthnRefused

_PURPOSE = "initial"


@dataclass(frozen=True, slots=True)
class InitialConsumption:
    """Only returned after the native transaction successfully commits."""
    state: str
    owner: int
    profile: int
    generation: int
    origin: str
    ceremony_id: str
    credential_fingerprint: str


def _credential_digest(credential):
    credential_id = bytes(credential.credential_id)
    return hashlib.sha256(len(credential_id).to_bytes(4, "big")
                          + credential_id + bytes(credential.public_key)).hexdigest()


def _require_fences():
    _require(connection.vendor == "postgresql" and connection.in_atomic_block)
    expected = (
        (get_user_model()._meta.db_table, "core_d1_birth_user_insert"),
        (get_user_model()._meta.db_table, "core_d1_birth_user_update"),
        (BasePatientProfile._meta.db_table, "core_d1_birth_profile_change"),
        (D1VaultInventory._meta.db_table, "core_d1_birth_inventory_change"),
        (D1AccountBirth._meta.db_table, "core_d1_birth_receipt_guard"),
        (D1AccountBirth._meta.db_table, "core_d1_provision_birth_guard"),
        (D1ProvisionOperation._meta.db_table, "core_d1_provision_operation_guard"),
        (D1ProductInitialConsumption._meta.db_table, "core_d1_product_initial_consumption_guard"),
    )
    with connection.cursor() as cursor:
        for table, name in expected:
            cursor.execute("""
                SELECT count(*) FROM pg_catalog.pg_trigger
                 WHERE NOT tgisinternal AND tgenabled IN ('O', 'A')
                   AND tgrelid=pg_catalog.to_regclass(%s) AND tgname=%s
                   AND current_setting('session_replication_role')='origin'
            """, [table, name])
            _require(cursor.fetchone()[0] == 1)


def _fresh_locked(user, profile, origin, credential):
    _require(_product_initial_enabled() and _current(credential, profile, origin))
    _require_fences()
    birth = D1AccountBirth.objects.select_for_update().filter(owner_id=user.pk).first()
    _require(birth is not None and not birth.held and not birth.provision_started
             and birth.profile_anchor == profile.pk and birth.origin == origin)
    # This metadata is only an explicit setup request, never a grant.
    request = D1ProductSetupJournal.objects.select_for_update().filter(owner_id=user.pk).first()
    _require(request is not None and request.state == request.State.PENDING
             and request.profile_anchor == profile.pk and request.birth_anchor == birth.pk
             and request.origin == origin and request.auth_version == profile.auth_token_version)
    _require(not D1VaultInventory.objects.filter(owner_id=user.pk).exists()
             and not D1ProvisionOperation.objects.filter(owner_id=user.pk).exists()
             and not D1ProductInitialConsumption.objects.filter(owner_id=user.pk).exists())
    return birth



def _resume_feature_enabled():
    return (_product_initial_enabled()
            and getattr(settings, "IAMINA_D1_PRODUCT_INITIAL_RESUME_ENABLED", False) is True)


def _resume_locked(user, profile, origin):
    """Return this owner's stale, unconsumed request under the native lock.
    This metadata is never a grant or a claim that browser storage exists.
    """
    _require(_resume_feature_enabled())
    _require_fences()
    birth = D1AccountBirth.objects.select_for_update().filter(owner_id=user.pk).first()
    _require(birth is not None and not birth.held and not birth.provision_started
             and birth.profile_anchor == profile.pk and birth.origin == origin)
    row = D1ProductSetupJournal.objects.select_for_update().filter(owner_id=user.pk).first()
    _require(row is not None and row.state == row.State.PENDING
             and row.owner_id == user.pk and row.profile_anchor == profile.pk
             and row.birth_anchor == birth.pk and row.origin == origin
             and row.auth_version < profile.auth_token_version)
    _require(not D1VaultInventory.objects.filter(owner_id=user.pk).exists()
             and not D1ProvisionOperation.objects.filter(owner_id=user.pk).exists()
             and not D1ProductInitialConsumption.objects.filter(owner_id=user.pk).exists()
             and not D1WebAuthnCredential.objects.filter(owner_id=user.pk).exists())
    ceremony = D1WebAuthnCeremony.objects.select_for_update().filter(owner_id=user.pk).first()
    if ceremony is not None:
        # Leave expired enrollment cleanup to the existing canonical begin.
        # Never retire a live or ambiguous challenge as part of recovery.
        _require(ceremony.profile_anchor == profile.pk and ceremony.origin == origin
                 and ceremony.purpose == "enroll" and ceremony.expires_at <= _now())
    return row


def can_resume_initial_setup(native_token, *, origin):
    """Coarse guidance only, no mutation and no grant."""
    if not _resume_feature_enabled():
        return False
    def work(user, profile, digest):
        _resume_locked(user, profile, origin)
        return True
    try:
        return _run(native_token, origin, work) is True
    except WebAuthnRefused:
        return False


def resume_initial_setup(native_token, password, *, origin):
    """Explicitly rebind only the same unconsumed setup metadata.
    Fresh native identity/password and the canonical transaction stay mandatory.
    Existing vaults, credentials, receipts and active challenges remain untouched.
    """
    _require(_resume_feature_enabled())
    _require(type(password) is str and 0 < len(password) <= 1024)
    def work(user, profile, digest):
        _require(check_password(password, user.password))
        row = _resume_locked(user, profile, origin)
        _require(_session_digest(native_token, user, profile, origin=origin) == digest)
        row.auth_version = profile.auth_token_version
        row.save(update_fields=["auth_version", "updated_at"])
        _require(_session_digest(native_token, user, profile, origin=origin) == digest)
        return True
    return _run(native_token, origin, work)


def begin_initial(native_token, password, *, origin):
    """Normal password + registered credential ceremony; no initial right."""
    _require(_product_initial_enabled())
    def guard(user, profile, digest, credential):
        _fresh_locked(user, profile, origin, credential)
    return _begin(native_token, password, origin, _PURPOSE, guard=guard)


def consume_initial(native_token, ceremony_id, assertion, *, origin):
    """Consume exactly once inside independent native assertion verification.

    The callback runs under the real native account transaction after
    WebAuthn signature/challenge/credential verification. The product ledger
    and existing birth fence commit together. This is not a local-vault claim.
    """
    _require(_product_initial_enabled())
    def consume(user, profile, digest, credential, verified_ceremony):
        birth = _fresh_locked(user, profile, origin, credential)
        fingerprint = _credential_digest(credential)
        D1ProductInitialConsumption.objects.create(
            owner_id=user.pk, profile_anchor=profile.pk,
            birth_nonce=birth.birth_nonce, origin=origin,
            credential_digest=fingerprint, ceremony_id=verified_ceremony,
            session_digest=digest)
        birth.refresh_from_db(fields=["provision_started", "held"])
        _require(birth.provision_started and not birth.held)
        return InitialConsumption(
            "initial_consumed", user.pk, profile.pk, profile.auth_token_version,
            origin, verified_ceremony, fingerprint)
    return _finish(native_token, ceremony_id, origin, _PURPOSE, None, assertion,
                   after_verified=consume)


_UNLOCK = "unlock"


@dataclass(frozen=True, slots=True)
class ExistingVerification:
    state: str
    owner: int
    profile: int
    generation: int
    origin: str
    ceremony_id: str
    credential_fingerprint: str


def _existing_locked(user, profile, origin, credential):
    _require(_product_initial_enabled() and _current(credential, profile, origin))
    _require_fences()
    birth = D1AccountBirth.objects.select_for_update().filter(owner_id=user.pk).first()
    row = D1ProductInitialConsumption.objects.select_for_update().filter(owner_id=user.pk).first()
    _require(birth is not None and row is not None
             and birth.provision_started and not birth.held
             and birth.profile_anchor == profile.pk and birth.origin == origin
             and row.profile_anchor == profile.pk and row.origin == origin
             and row.birth_nonce == birth.birth_nonce
             and row.credential_digest == _credential_digest(credential)
             and not D1VaultInventory.objects.filter(owner_id=user.pk).exists()
             and not D1ProvisionOperation.objects.filter(owner_id=user.pk).exists())
    return row


def begin_existing(native_token, password, *, origin):
    """Ordinary existing-only native challenge. No creation."""
    _require(_product_initial_enabled())
    def guard(user, profile, digest, credential):
        _existing_locked(user, profile, origin, credential)
    return _begin(native_token, password, origin, _UNLOCK, guard=guard)


def verify_existing(native_token, ceremony_id, assertion, *, origin):
    """Verify same native identity and registered key against consumed setup.
    Missing local storage must still refuse on-device; this cannot create it."""
    _require(_product_initial_enabled())
    def verified(user, profile, digest, credential, verified_ceremony):
        row = _existing_locked(user, profile, origin, credential)
        return ExistingVerification(
            "existing_verified", user.pk, profile.pk, profile.auth_token_version,
            origin, verified_ceremony, row.credential_digest)
    return _finish(native_token, ceremony_id, origin, _UNLOCK, None, assertion,
                   after_verified=verified)
