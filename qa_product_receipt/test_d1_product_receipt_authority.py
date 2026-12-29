"""Synthetic real native WebAuthn verification and product evidence signer.
No grant, live key, patient, route or qualification authority.
"""
import secrets
import time

import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from django.db import IntegrityError, connection, transaction
from django.test import override_settings
from core.d1_product_setup_journal import product_setup_request, ProductSetupRequestStatus as JournalStatus
from core.d1_product_receipt_authority import (
    ProductSetupReceiptAuthority, verify_setup_evidence,
    ProductSetupEvidence, _key_id, _credential_digest, _session_commitment,
)
from core.d1_webauthn_identity import begin_enrollment, finish_enrollment, begin_assertion
from core.d1_webauthn_verifier import WebAuthnRefused
from core.models import (
    BasePatientProfile, D1AccountBirth, D1ProductReceiptAttempt,
    D1ProductSetupJournal, D1ProvisionOperation, D1WebAuthnCredential,
)
from core.tests import test_d1_webauthn_identity as wire
from core.tests.test_d1_product_vault_status import _native, ORIGIN, PASSWORD

pytestmark=pytest.mark.django_db(transaction=True)


@pytest.fixture(autouse=True)
def isolated(settings):
    assert connection.vendor=="postgresql"
    assert connection.settings_dict["HOST"]=="127.0.0.1"
    assert connection.settings_dict["NAME"]=="test_iamina_phase1_ci"
    settings.IAMINA_D1_HTTP_MODE="admission"
    settings.IAMINA_D1_WEB_ORIGIN=ORIGIN


@pytest.fixture
def authority(settings):
    # Ephemeral private key in this isolated server test only; not a fixture
    # receipt, not a product key, and never serialized or published.
    signer=ec.generate_private_key(ec.SECP256R1())
    settings.IAMINA_D1_PRODUCT_RECEIPT_ENABLED=True
    settings.IAMINA_D1_PRODUCT_RECEIPT_ISSUER_KEY_ID=_key_id(signer.public_key())
    return ProductSetupReceiptAuthority(signing_key=signer,origin=ORIGIN),signer.public_key()


def account(name, *, journal=True):
    user,token=_native(name)
    if journal:
        assert product_setup_request(native_token=token,origin=ORIGIN,action="begin") is JournalStatus.PENDING_VERIFICATION
    authenticator=ec.generate_private_key(ec.SECP256R1())
    cid=secrets.token_bytes(32)
    options=begin_enrollment(token,PASSWORD,origin=ORIGIN)
    assert finish_enrollment(token,options.ceremony_id,
        wire.registration(authenticator,options,cid),
        wire.assertion(authenticator,options,count=1,cid=cid),origin=ORIGIN)
    return user,token,authenticator,cid


def test_real_verified_product_evidence_and_one_shot(authority):
    issuer,public=authority
    user,token,authenticator,cid=account("product-receipt-a")
    operation,options=issuer.begin(token,PASSWORD)
    receipt=issuer.finish(token,operation,options.ceremony_id,
                         wire.assertion(authenticator,options,count=2,cid=cid))
    assert isinstance(receipt,ProductSetupEvidence)
    assert not receipt.provisioning_authorized and not receipt.admission_authorized
    credential=D1WebAuthnCredential.objects.get(owner=user)
    profile=BasePatientProfile.objects.get(patient=user)
    expectations=dict(expected_owner=user.pk,expected_generation=profile.auth_token_version,
        expected_origin=ORIGIN,expected_operation=operation,
        expected_credential=_credential_digest(credential),
        expected_session_commitment=_session_commitment(D1ProductReceiptAttempt.objects.get(owner=user).session_digest),
        now=time.time())
    verified=verify_setup_evidence(payload=receipt.payload,signature=receipt.signature,
                                  trusted_public_key=public,**expectations)
    assert verified["proofVerified"] is True
    assert verified["provisioningAuthorized"] is False and verified["admissionAuthorized"] is False
    assert verified["purpose"]=="setup-evidence"
    row=D1ProductReceiptAttempt.objects.get(owner=user)
    assert row.state==row.State.ISSUED and row.evidence_digest
    assert D1ProductSetupJournal.objects.get(owner=user).state=="evidence_issued"
    assert not D1AccountBirth.objects.get(owner=user).provision_started
    assert not D1ProvisionOperation.objects.exists()
    with pytest.raises(WebAuthnRefused):
        issuer.begin(token,PASSWORD)
    with pytest.raises(WebAuthnRefused):
        issuer.finish(token,operation,options.ceremony_id,
                     wire.assertion(authenticator,options,count=3,cid=cid))
    with pytest.raises(WebAuthnRefused):
        verify_setup_evidence(payload=receipt.payload,signature=receipt.signature,
            trusted_public_key=ec.generate_private_key(ec.SECP256R1()).public_key(),**expectations)
    with pytest.raises(WebAuthnRefused):
        verify_setup_evidence(payload=receipt.payload,signature=receipt.signature,
            trusted_public_key=public,**{**expectations,"expected_owner":user.pk+1})
    with pytest.raises(WebAuthnRefused):
        verify_setup_evidence(payload=receipt.payload,signature=receipt.signature,
            trusted_public_key=public,**{**expectations,"now":verified["expiresAt"]})
    with pytest.raises(WebAuthnRefused):
        verify_setup_evidence(payload=receipt.payload,signature=receipt.signature,
            trusted_public_key=public,**{**expectations,"expected_session_commitment":secrets.token_hex(32)})
    with pytest.raises(IntegrityError), transaction.atomic():
        D1ProductSetupJournal.objects.filter(owner=user).update(state="pending_verification")
    with pytest.raises(IntegrityError), transaction.atomic():
        D1ProductReceiptAttempt.objects.filter(owner=user).update(state="pending",evidence_digest=None)


def test_no_product_journal_or_disabled_configuration_refuses(authority):
    issuer,_=authority
    user,token,_,_=account("product-receipt-no-journal",journal=False)
    with pytest.raises(WebAuthnRefused):
        issuer.begin(token,PASSWORD)
    assert not D1ProductReceiptAttempt.objects.filter(owner=user).exists()
    other,other_token,_,_=account("product-receipt-disabled")
    with override_settings(IAMINA_D1_PRODUCT_RECEIPT_ENABLED=False):
        with pytest.raises(WebAuthnRefused):
            issuer.begin(other_token,PASSWORD)
    assert not D1ProductReceiptAttempt.objects.filter(owner=other).exists()


def test_ordinary_proof_is_not_product_evidence(authority):
    issuer,_=authority
    user,token,authenticator,cid=account("product-receipt-ordinary")
    options=begin_assertion(token,PASSWORD,origin=ORIGIN)
    with pytest.raises(WebAuthnRefused):
        issuer.finish(token,secrets.token_hex(32),options.ceremony_id,
                     wire.assertion(authenticator,options,count=2,cid=cid))
    assert not D1ProductReceiptAttempt.objects.filter(owner=user).exists()
    assert D1ProductSetupJournal.objects.get(owner=user).state=="pending_verification"


def test_product_cancellation_and_other_identity_refuse(authority):
    issuer,_=authority
    a,ta,ka,ca=account("product-receipt-cancel-a")
    b,tb,kb,cb=account("product-receipt-cancel-b")
    operation,options=issuer.begin(ta,PASSWORD)
    with pytest.raises(WebAuthnRefused):
        issuer.finish(tb,operation,options.ceremony_id,
                     wire.assertion(kb,options,count=2,cid=cb))
    assert not D1ProductReceiptAttempt.objects.filter(owner=b).exists()
    assert product_setup_request(native_token=ta,origin=ORIGIN,action="cancel") is JournalStatus.CANCELLED
    with pytest.raises(WebAuthnRefused):
        issuer.finish(ta,operation,options.ceremony_id,
                     wire.assertion(ka,options,count=2,cid=ca))
    assert D1ProductReceiptAttempt.objects.get(owner=a).state=="pending"
    assert D1ProductSetupJournal.objects.get(owner=a).state=="cancelled"
    assert D1ProductSetupJournal.objects.get(owner=b).state=="pending_verification"


def test_bad_native_signature_never_issues_receipt(authority):
    issuer,_=authority
    user,token,authenticator,cid=account("product-receipt-bad-signature")
    operation,options=issuer.begin(token,PASSWORD)
    wrong=ec.generate_private_key(ec.SECP256R1())
    with pytest.raises(WebAuthnRefused):
        issuer.finish(token,operation,options.ceremony_id,
                     wire.assertion(wrong,options,count=2,cid=cid))
    row=D1ProductReceiptAttempt.objects.get(owner=user)
    assert row.state=="pending" and row.evidence_digest is None
    assert D1ProductSetupJournal.objects.get(owner=user).state=="pending_verification"
    with pytest.raises(WebAuthnRefused):
        issuer.begin(token,PASSWORD)
