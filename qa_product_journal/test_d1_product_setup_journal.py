"""Synthetic native lifecycle and durable metadata, no vault grant."""
import pytest
from django.db import connection
from django.test import override_settings
from core.models import D1ProductSetupJournal, D1AccountBirth, D1ProvisionOperation
from core.d1_product_setup_journal import product_setup_request, ProductSetupRequestStatus as Status
from core.native_auth import issue_native_token, revoke_native_tokens
from core.tests.test_d1_product_vault_status import _native, ORIGIN

pytestmark = pytest.mark.django_db(transaction=True)


@pytest.fixture(autouse=True)
def isolated(settings):
    assert connection.vendor == "postgresql"
    assert connection.settings_dict["HOST"] == "127.0.0.1"
    assert connection.settings_dict["NAME"] == "test_iamina_phase1_ci"
    settings.IAMINA_D1_HTTP_MODE = "admission"
    settings.IAMINA_D1_WEB_ORIGIN = ORIGIN


def _request(token, action, origin=ORIGIN):
    return product_setup_request(native_token=token, origin=origin, action=action)


def test_actual_native_a_b_journals_are_durable_isolated_and_idempotent():
    a, ta = _native("product-journal-a")
    b, tb = _native("product-journal-b")
    birth_before = list(D1AccountBirth.objects.order_by("pk").values())
    assert _request(ta, "inspect") is Status.UNAVAILABLE
    assert not D1ProductSetupJournal.objects.exists()
    assert _request(ta, "begin") is Status.PENDING_VERIFICATION
    first = D1ProductSetupJournal.objects.get(owner=a)
    assert _request(ta, "begin") is Status.PENDING_VERIFICATION
    assert D1ProductSetupJournal.objects.get(owner=a).pk == first.pk
    assert _request(tb, "begin") is Status.PENDING_VERIFICATION
    assert D1ProductSetupJournal.objects.count() == 2
    assert _request(ta, "cancel") is Status.CANCELLED
    assert _request(ta, "begin") is Status.CANCELLED
    assert _request(tb, "inspect") is Status.PENDING_VERIFICATION
    assert D1ProductSetupJournal.objects.get(owner=a).state == "cancelled"
    assert D1ProductSetupJournal.objects.get(owner=b).state == "pending_verification"
    assert list(D1AccountBirth.objects.order_by("pk").values()) == birth_before
    assert not D1ProvisionOperation.objects.exists()


def test_revocation_and_reauthentication_do_not_reissue_journal():
    a, ta = _native("product-journal-revoked")
    assert _request(ta, "begin") is Status.PENDING_VERIFICATION
    first = D1ProductSetupJournal.objects.get(owner=a)
    revoke_native_tokens(a)
    assert _request(ta, "inspect") is Status.UNAVAILABLE
    # Existing official native issuer, synthetic account only. A new
    # authentication generation must not silently reuse/reissue metadata.
    renewed = issue_native_token(a)
    assert _request(renewed, "begin") is Status.RECOVERY_REQUIRED
    after = D1ProductSetupJournal.objects.get(owner=a)
    assert after.pk == first.pk and after.auth_version == first.auth_version


def test_origin_mode_legacy_and_unknown_action_do_not_create_requests():
    a, ta = _native("product-journal-origin")
    assert _request(ta, "begin", "https://other.example.invalid") is Status.UNAVAILABLE
    assert _request(ta, "unknown") is Status.UNAVAILABLE
    with override_settings(IAMINA_D1_HTTP_MODE="legacy"):
        assert _request(ta, "begin") is Status.UNAVAILABLE
        b, tb = _native("product-journal-legacy")
    assert _request(tb, "begin") is Status.UNAVAILABLE
    assert not D1ProductSetupJournal.objects.exists()
