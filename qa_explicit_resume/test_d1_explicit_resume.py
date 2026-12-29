"""Only isolated synthetic PostgreSQL, real native identity and journal transaction."""
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from threading import Barrier
import json
import os
import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from django.db import connection, connections, OperationalError
from django.test import Client, override_settings
from django.utils import timezone
from core.api.v1.auth import NativeRegisterRequest, register_native
from core.d1_product_initial_authorization import (
    can_resume_initial_setup, resume_initial_setup, begin_initial, consume_initial,
)
from core.d1_product_setup_journal import product_setup_request, ProductSetupRequestStatus as Status
from core.d1_webauthn_identity import begin_enrollment, finish_enrollment
from core.d1_webauthn_verifier import WebAuthnRefused
from core.d1_vault_inventory import record_negative_observation
from core.models import (D1ProductSetupJournal, D1AccountBirth,
    D1ProductInitialConsumption, D1WebAuthnCredential, D1WebAuthnCeremony,
    D1VaultInventory, D1ProvisionOperation)
from core.native_auth import verify_native_token, revoke_native_tokens
from core.tests.test_d1_account_birth import request, ORIGIN, PASSWORD
from core.tests.test_d1_webauthn_identity import registration, assertion

pytestmark = pytest.mark.django_db(transaction=True)

@pytest.fixture(autouse=True)
def isolated(settings):
    assert os.environ.get("GITHUB_ACTIONS") == "true"
    assert os.environ.get("GITHUB_REPOSITORY") == "lafabriquedapollon-cpu/IAMINA-D1-PUBLIC-SYNTHETIC-QA"
    assert os.environ.get("D1_COMMON_QA_RUNNER") == "1"
    assert connection.vendor == "postgresql"
    assert connection.settings_dict["HOST"] == "127.0.0.1"
    assert connection.settings_dict["NAME"] == "test_iamina_phase1_ci"
    connection.ensure_connection()
    assert 160000 <= connection.pg_version < 170000
    settings.IAMINA_D1_HTTP_MODE = "admission"
    settings.IAMINA_D1_WEB_ORIGIN = ORIGIN
    settings.IAMINA_D1_WEBAUTHN_HTTP_ENABLED = True
    settings.IAMINA_D1_PRODUCT_INITIAL_ENABLED = True
    settings.IAMINA_D1_PRODUCT_INITIAL_RESUME_ENABLED = True
    settings.IAMINA_D1_PROVISION_QUALIFICATION = False

def native(name):
    result = register_native(request(), NativeRegisterRequest(email=name+"@example.invalid", password=PASSWORD))
    return verify_native_token(result["access_token"]), result["access_token"]

def login(user):
    result = Client().post("/api/v1/auth/login",
        data=json.dumps({"email":user.email,"password":PASSWORD}), content_type="application/json",
        secure=True, HTTP_ORIGIN=ORIGIN)
    assert result.status_code == 200
    return result.json()["access_token"]

def prepare(token):
    return product_setup_request(native_token=token, origin=ORIGIN, action="begin")

def http(token, path, body):
    return Client().post("/api/v1/d1/product/initial/"+path, data=json.dumps(body),
                         content_type="application/json", secure=True, HTTP_ORIGIN=ORIGIN,
                         HTTP_AUTHORIZATION="Bearer "+token)

def stale(name):
    user, token = native(name)
    assert prepare(token) is Status.PENDING_VERIFICATION
    row = D1ProductSetupJournal.objects.get(owner=user)
    revoke_native_tokens(user)
    return user, token, login(user), row

def unchanged(user, prior):
    row=D1ProductSetupJournal.objects.get(owner=user)
    assert row.pk==prior.pk and row.auth_version==prior.auth_version
    assert row.created_at==prior.created_at and row.state==prior.state

def no_right(user):
    assert not D1ProductInitialConsumption.objects.filter(owner=user).exists()
    assert not D1VaultInventory.objects.filter(owner=user).exists()
    assert not D1ProvisionOperation.objects.filter(owner=user).exists()

def test_guidance_is_readonly_explicit_resume_then_ordinary_prepare():
    user, old, token, row = stale("resume-main")
    assert prepare(token) is Status.RECOVERY_REQUIRED
    assert can_resume_initial_setup(token, origin=ORIGIN)
    result=http(token,"prepare",{})
    assert result.status_code==200 and result.json()=={"setupPending":False,"initialConsumed":False,"admissionAuthorized":False,"resumeRequired":True}
    unchanged(user,row)
    with pytest.raises(WebAuthnRefused):
        resume_initial_setup(old,PASSWORD,origin=ORIGIN)
    assert not can_resume_initial_setup(old,origin=ORIGIN)
    with pytest.raises(WebAuthnRefused):
        resume_initial_setup(token,"incorrect-synthetic",origin=ORIGIN)
    with pytest.raises(WebAuthnRefused):
        resume_initial_setup(token,PASSWORD,origin="https://other.example.invalid")
    unchanged(user,row)
    result=http(token,"resume",{"password":PASSWORD})
    assert result.status_code==200 and result.json()=={"setupPending":True,"initialConsumed":False,"admissionAuthorized":False}
    after=D1ProductSetupJournal.objects.get(owner=user)
    assert after.pk==row.pk and after.created_at==row.created_at and after.state==row.state
    assert after.auth_version>row.auth_version
    assert prepare(token) is Status.PENDING_VERIFICATION
    assert not can_resume_initial_setup(token,origin=ORIGIN)
    assert http(token,"resume",{"password":PASSWORD}).status_code==403
    no_right(user)
    assert not D1WebAuthnCredential.objects.filter(owner=user).exists()

def test_foreign_identity_and_default_off_deny_without_changes():
    a, _, token, row=stale("resume-a")
    b, tb=native("resume-b")
    assert not can_resume_initial_setup(tb,origin=ORIGIN)
    with pytest.raises(WebAuthnRefused):
        resume_initial_setup(tb,PASSWORD,origin=ORIGIN)
    with override_settings(IAMINA_D1_PRODUCT_INITIAL_RESUME_ENABLED=False):
        assert not can_resume_initial_setup(token,origin=ORIGIN)
        assert http(token,"resume",{"password":PASSWORD}).status_code==503
        with pytest.raises(WebAuthnRefused):
            resume_initial_setup(token,PASSWORD,origin=ORIGIN)
    unchanged(a,row)
    assert not D1ProductSetupJournal.objects.filter(owner=b).exists()
    no_right(a);no_right(b)

def test_held_and_cancelled_journal_deny():
    a, _, ta, row=stale("resume-held")
    record_negative_observation(a.pk,"legacy")
    assert D1AccountBirth.objects.get(owner=a).held
    assert not can_resume_initial_setup(ta,origin=ORIGIN)
    with pytest.raises(WebAuthnRefused):
        resume_initial_setup(ta,PASSWORD,origin=ORIGIN)
    unchanged(a,row)
    b,tb=native("resume-cancelled")
    assert prepare(tb) is Status.PENDING_VERIFICATION
    assert product_setup_request(native_token=tb,origin=ORIGIN,action="cancel") is Status.CANCELLED
    before=D1ProductSetupJournal.objects.get(owner=b)
    revoke_native_tokens(b)
    tb=login(b)
    assert not can_resume_initial_setup(tb,origin=ORIGIN)
    with pytest.raises(WebAuthnRefused):
        resume_initial_setup(tb,PASSWORD,origin=ORIGIN)
    unchanged(b,before)

def enrolled(owner, token):
    key=ec.generate_private_key(ec.SECP256R1())
    opt=begin_enrollment(token,PASSWORD,origin=ORIGIN)
    assert finish_enrollment(token,opt.ceremony_id,registration(key,opt),assertion(key,opt),origin=ORIGIN) is True
    assert D1WebAuthnCredential.objects.filter(owner=owner).exists()
    return key

def test_already_enrolled_stale_journal_denied():
    owner, token=native("resume-enrolled")
    assert prepare(token) is Status.PENDING_VERIFICATION
    enrolled(owner,token)
    before=D1ProductSetupJournal.objects.get(owner=owner)
    revoke_native_tokens(owner)
    token=login(owner)
    assert not can_resume_initial_setup(token,origin=ORIGIN)
    with pytest.raises(WebAuthnRefused):
        resume_initial_setup(token,PASSWORD,origin=ORIGIN)
    unchanged(owner,before)
    assert D1WebAuthnCredential.objects.filter(owner=owner).count()==1
    assert not D1ProductInitialConsumption.objects.filter(owner=owner).exists()

def test_already_consumed_stale_journal_denied():
    owner, token=native("resume-consumed")
    assert prepare(token) is Status.PENDING_VERIFICATION
    key=enrolled(owner,token)
    initial=begin_initial(token,PASSWORD,origin=ORIGIN)
    receipt=consume_initial(token,initial.ceremony_id,assertion(key,initial,count=2),origin=ORIGIN)
    assert receipt.state=="initial_consumed"
    before=D1ProductSetupJournal.objects.get(owner=owner)
    revoke_native_tokens(owner)
    token=login(owner)
    assert D1ProductInitialConsumption.objects.filter(owner=owner).count()==1
    assert not can_resume_initial_setup(token,origin=ORIGIN)
    with pytest.raises(WebAuthnRefused):
        resume_initial_setup(token,PASSWORD,origin=ORIGIN)
    unchanged(owner,before)
    assert D1ProductInitialConsumption.objects.filter(owner=owner).count()==1
    assert D1WebAuthnCredential.objects.filter(owner=owner).count()==1

def test_live_challenge_denies_expired_remains_for_native_begin():
    user,_,token,row=stale("resume-challenge")
    old=begin_enrollment(token,PASSWORD,origin=ORIGIN)
    assert not can_resume_initial_setup(token,origin=ORIGIN)
    with pytest.raises(WebAuthnRefused):
        resume_initial_setup(token,PASSWORD,origin=ORIGIN)
    unchanged(user,row)
    D1WebAuthnCeremony.objects.filter(owner=user).update(expires_at=timezone.now()-timedelta(seconds=1))
    assert can_resume_initial_setup(token,origin=ORIGIN)
    assert resume_initial_setup(token,PASSWORD,origin=ORIGIN) is True
    assert D1WebAuthnCeremony.objects.filter(owner=user,ceremony_id=old.ceremony_id).exists()
    new=begin_enrollment(token,PASSWORD,origin=ORIGIN)
    assert new.ceremony_id!=old.ceremony_id
    assert not D1WebAuthnCeremony.objects.filter(owner=user,ceremony_id=old.ceremony_id).exists()
    no_right(user)

def test_concurrent_resume_one_winner_and_no_grant():
    user,_,token,row=stale("resume-race")
    gate=Barrier(2)
    def work():
        try:
            gate.wait(timeout=10)
            return resume_initial_setup(token,PASSWORD,origin=ORIGIN)
        except WebAuthnRefused:
            return False
        finally:
            connections.close_all()
    with ThreadPoolExecutor(max_workers=2) as pool:
        jobs=[pool.submit(work) for _ in range(2)]
        assert sorted(f.result(timeout=20) for f in jobs)==[False,True]
    new=D1ProductSetupJournal.objects.get(owner=user)
    assert new.pk==row.pk and new.created_at==row.created_at and new.auth_version>row.auth_version
    no_right(user)
    assert not D1WebAuthnCredential.objects.filter(owner=user).exists()

def test_postwrite_failure_rolls_back_existing_journal(monkeypatch):
    user,_,token,before=stale("resume-rollback")
    original=D1ProductSetupJournal.save
    def fail_after(self,*args,**kwargs):
        original(self,*args,**kwargs)
        raise OperationalError("synthetic rollback")
    with monkeypatch.context() as patch:
        patch.setattr(D1ProductSetupJournal,"save",fail_after)
        with pytest.raises(WebAuthnRefused):
            resume_initial_setup(token,PASSWORD,origin=ORIGIN)
    unchanged(user,before)
    assert can_resume_initial_setup(token,origin=ORIGIN)
    assert resume_initial_setup(token,PASSWORD,origin=ORIGIN) is True
    no_right(user)
