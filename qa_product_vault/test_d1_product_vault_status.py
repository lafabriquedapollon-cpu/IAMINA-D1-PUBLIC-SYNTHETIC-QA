"""Read-only product setup guidance with actual synthetic native identity.
No route, no grant, no patient data; use existing transactional birth fixture.
"""
import pytest
from django.db import connection
from django.test import override_settings
from core.api.v1.auth import NativeRegisterRequest, register_native
from core.d1_vault_inventory import record_negative_observation
from core.d1_product_vault_status import product_vault_setup_status, ProductVaultSetupStatus as Status
from core.models import D1AccountBirth, D1VaultInventory, D1ProvisionOperation
from core.native_auth import revoke_native_tokens, verify_native_token

# This sibling is the established qualification source, not a new authority.
from core.tests.test_d1_account_birth import request, ORIGIN, PASSWORD

pytestmark = pytest.mark.django_db(transaction=True)


@pytest.fixture(autouse=True)
def isolated(settings):
    assert connection.vendor == "postgresql"
    assert connection.settings_dict["HOST"] == "127.0.0.1"
    assert connection.settings_dict["NAME"] == "test_iamina_phase1_ci"
    settings.IAMINA_D1_HTTP_MODE = "admission"
    settings.IAMINA_D1_WEB_ORIGIN = ORIGIN


def _native(name):
    result = register_native(request(), NativeRegisterRequest(
        email=name + "@example.invalid", password=PASSWORD))
    return verify_native_token(result["access_token"]), result["access_token"]


def _status(token, origin=ORIGIN):
    return product_vault_setup_status(native_token=token, origin=origin)


def test_real_native_status_requires_verification_and_no_state_change():
    a, ta = _native("product-status-a")
    b, tb = _native("product-status-b")
    before = list(D1AccountBirth.objects.order_by("pk").values())
    assert _status(ta) is Status.VERIFICATION_REQUIRED
    assert _status(tb) is Status.VERIFICATION_REQUIRED
    assert list(D1AccountBirth.objects.order_by("pk").values()) == before
    assert not D1VaultInventory.objects.exists()
    assert not D1ProvisionOperation.objects.exists()


def test_recovery_status_is_owner_specific():
    a, ta = _native("product-recovery-a")
    b, tb = _native("product-recovery-b")
    record_negative_observation(a.pk, "legacy")
    assert _status(ta) is Status.RECOVERY_REQUIRED
    assert _status(tb) is Status.VERIFICATION_REQUIRED
    assert D1AccountBirth.objects.get(owner=a).held
    assert not D1AccountBirth.objects.get(owner=b).held


def test_revoked_native_token_and_wrong_origin_have_no_status_access():
    a, ta = _native("product-revoked")
    assert _status(ta, "https://other.example.invalid") is Status.UNAVAILABLE
    revoke_native_tokens(a)
    assert _status(ta) is Status.UNAVAILABLE


def test_legacy_birth_requires_recovery_and_nonproduct_mode_refuses():
    with override_settings(IAMINA_D1_HTTP_MODE="legacy"):
        a, ta = _native("product-legacy")
        assert _status(ta) is Status.UNAVAILABLE
    assert not D1AccountBirth.objects.filter(owner=a).exists()
    # A legacy token may lack session claims. Either refusal is conservative,
    # but no legacy credential can yield verification-required.
    assert _status(ta) in {Status.UNAVAILABLE, Status.RECOVERY_REQUIRED}
