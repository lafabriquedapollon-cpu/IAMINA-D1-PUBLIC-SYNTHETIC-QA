"""Actual D1 product host, local loopback TLS runner only.

Uses the normal release UI, native identity, native WebAuthn and Chrome's
official virtual authenticator with its real PRF support. No app-side PRF
substitute, credential import/export, fake lease, qualification grant, storage
reset, bypass, or external service. Same-target reload proves persistence;
positive authentication after physical tab close remains unqualified.
"""
import os
import re
import shutil
import ssl
import subprocess
import threading
import time
from pathlib import Path
from socketserver import ThreadingMixIn
from urllib.parse import urlsplit
from wsgiref.simple_server import WSGIServer, WSGIRequestHandler, make_server

import pytest
from django.contrib.auth import get_user_model
from django.core.wsgi import get_wsgi_application
from django.db import connection
from playwright.sync_api import sync_playwright

from core.d1_provision_authority import _qualification
from core.tests import test_d1_account_birth as birth
from core.models import D1ProductInitialConsumption, D1AccountBirth

ORIGIN = "https://iamina-web.example.invalid"
HOST = "iamina-web.example.invalid"
pytestmark = pytest.mark.django_db(transaction=True)
UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
LOGIN="/api/v1/auth/login"
LOGOUT="/api/v1/auth/logout"
EB="/api/v1/d1/webauthn/enroll/begin"
EF="/api/v1/d1/webauthn/enroll/finish"
IB="/api/v1/d1/product/initial/begin"
IF="/api/v1/d1/product/initial/finish"
OB="/api/v1/d1/product/open/begin"
OF="/api/v1/d1/product/open/finish"
NATIVE_PATHS={("POST",p) for p in (LOGIN,LOGOUT,EB,EF,IB,IF,OB,OF)}|{("GET","/api/v1/health")}


class _LocalTLS(ThreadingMixIn,WSGIServer):
    daemon_threads=True


class _SecureRequest(WSGIRequestHandler):
    def get_environ(self):
        values=super().get_environ()
        values["HTTPS"]="on"
        return values
    def log_message(self,*args):
        pass


def _runner_path(name):
    temp=Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    path=Path(os.environ[name]).resolve(strict=True)
    assert path.is_relative_to(temp)
    return path


def _fixture_users():
    # Existing guard restricts this fixture to the exact disposable PG runner.
    _qualification(ORIGIN)
    model=get_user_model()
    names=("d1-release-a","d1-release-b")
    assert not model.objects.filter(email__in=[n+"@example.invalid" for n in names]).exists()
    users=tuple(birth.create(n) for n in names)
    assert users[0].pk!=users[1].pk
    for user in users:
        assert D1AccountBirth.objects.filter(owner_id=user.pk,provision_started=False,held=False).exists()
        assert not D1ProductInitialConsumption.objects.filter(owner_id=user.pk).exists()
    return users


def _static_boot_application(build_root,build_files):
    # Existing isolated runner static adapter, no arbitrary file serving.
    from mimetypes import guess_type
    root=build_root.resolve(strict=True)
    allow={"/"+name for name in build_files}
    def app(environ,start_response):
        method=environ["REQUEST_METHOD"]
        if method not in ("GET","HEAD"):
            start_response("405 Method Not Allowed",[("Content-Length","0")]);return [b""]
        path=environ["PATH_INFO"]
        path="/index.html" if path=="/" else path
        if path not in allow:
            start_response("404 Not Found",[("Content-Length","0")]);return [b""]
        file=(root/path.removeprefix("/")).resolve(strict=True)
        if not file.is_relative_to(root) or not file.is_file():
            start_response("404 Not Found",[("Content-Length","0")]);return [b""]
        content=file.read_bytes()
        content_type={".mjs":"text/javascript",".js":"text/javascript",".wasm":"application/wasm"}.get(
            file.suffix) or guess_type(file.name)[0] or "application/octet-stream"
        start_response("200 OK",[("Content-Type",content_type),("Content-Length",str(len(content))),
            ("Cache-Control","no-store"),("X-Content-Type-Options","nosniff")])
        return [content if method=="GET" else b""]
    return app


def _compose_roles(static,native,build_files):
    assets={"/"+name for name in build_files}|{"/"}
    def app(environ,start_response):
        method,path=environ["REQUEST_METHOD"],environ["PATH_INFO"]
        if method in ("GET","HEAD") and path in assets:
            return static(environ,start_response)
        if not environ.get("QUERY_STRING") and (method,path) in NATIVE_PATHS:
            return native(environ,start_response)
        start_response("404 Not Found",[("Content-Length","0"),("Cache-Control","no-store")])
        return [b""]
    return app


def _build_product():
    source=Path(os.environ["D1_QA_FRONTEND_ROOT"]).resolve(strict=True)
    out=Path(os.environ["RUNNER_TEMP"])/"d1-product-release-c4"
    assert not out.exists()
    print("D1_RELEASE_COMPILE_BEGIN",flush=True)
    subprocess.run(["flutter","build","web","--release","--no-pub",
        "--no-wasm-dry-run","--no-web-resources-cdn","--base-href=/",
        "--target=lib/main.dart",f"--output={out}",
        "--dart-define=IAMINA_D1_CUTOVER_CANDIDATE=true",
        "--dart-define=IAMINA_D1_PRODUCT_RELEASE_CANDIDATE=true",
        "--dart-define=IAMINA_D1_SYNTHETIC_ENTRY=false",
        "--dart-define=ENABLE_FIREBASE_MIGRATION=false",
        "--dart-define=IAMINA_REMOTE_ACCOUNT_SIGN_IN=true",
        "--dart-define=IAMINA_REMOTE_ACCOUNT_ENROLLMENT=false",
        f"--dart-define=API_BASE_URL={ORIGIN}"],
        cwd=source,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    files=tuple(sorted(str(p.relative_to(out)) for p in out.rglob("*") if p.is_file()))
    required={"index.html","main.dart.js","d1_release/d1_product_release_bootstrap.mjs",
        "d1_release/d1_product_release_bridge.mjs","d1_release/d1_product_prf_native.mjs",
        "d1_release/d1_admission_store.mjs","d1_release/d1_patient_journal_codec.mjs",
        "d1_release/d1_journal_business_payload_v1.mjs","d1_release/d1_archive_candidate.mjs"}
    assert required.issubset(files)
    print("D1_RELEASE_COMPILE_PASS",flush=True)
    return out,files


def _semantics(page):
    page.wait_for_selector("flutter-view, flt-glass-pane",timeout=60000)
    placeholder=page.locator("flt-semantics-placeholder")
    # Enable actual Flutter accessibility semantics, as in existing harness.
    placeholder.wait_for(state="attached",timeout=30000)
    placeholder.evaluate("(element) => element.click()")


def _choice_chip(page,label):
    # Flutter ChoiceChip exposes button semantics and checked state on Web.
    # Use strict accessible name and roles, not DOM text of a painted label.
    page.get_by_role("button",name=label,exact=True).or_(
        page.get_by_role("checkbox",name=label,exact=True)).click()


def _login(page,user,initial,label):
    def marker(name):
        print(f"D1_RELEASE_UI_{label}_{name}",flush=True)
    marker("GUEST_SIGNIN_BEGIN")
    page.get_by_role("button",name="Sign in",exact=True).click()
    marker("GUEST_SIGNIN_PASS")
    marker("INTENT_BEGIN")
    try:
        _choice_chip(page,"First vault" if initial else "Existing vault")
    except Exception:
        if page.get_by_text("Sign-in unavailable in this test build.",exact=True).is_visible():
            marker("HOST_UNAVAILABLE_VISIBLE")
        raise
    marker("INTENT_PASS")
    email=page.locator('input[data-d2-native="email"]')
    password=page.locator('input[data-d2-native="password"]')
    marker("FIELDS_BEGIN")
    email.wait_for(timeout=15000);password.wait_for(timeout=15000)
    marker("FIELDS_PASS")
    marker("FILL_BEGIN")
    email.fill(user.email);password.fill(birth.PASSWORD)
    marker("FILL_PASS")
    marker("SUBMIT_BEGIN")
    page.get_by_role("button",name="Sign in",exact=True).click()
    marker("SUBMIT_PASS")
    marker("VAULT_BEGIN")
    try:
        page.get_by_text("Verified local vault",exact=True).wait_for(timeout=120000)
    except Exception:
        if page.get_by_text("Identity not confirmed. Try again.",exact=True).is_visible():
            marker("IDENTITY_REFUSAL_VISIBLE")
        raise
    marker("VAULT_PASS")


def _journal_stage(label,operation,step,call):
    # Fixed labels only. No visible values, credentials, URLs, bodies or
    # arbitrary application content. Timings are monotonic elapsed ms.
    start=time.monotonic()
    marker=f"D1_RELEASE_JOURNAL_{label}_{operation}_{step}"
    print(marker+"_BEGIN",flush=True)
    try:
        result=call()
    except Exception:
        print(marker+"_FAIL_MS_"+str(int((time.monotonic()-start)*1000)),flush=True)
        raise
    print(marker+"_PASS_MS_"+str(int((time.monotonic()-start)*1000)),flush=True)
    return result


def _scroll_public(page,locator,direction):
    # Normal wheel movement in the middle of the visible Flutter scroll area.
    # No internal widget/DOM storage access, retry of actions, or secret data.
    assert direction in (-1,1)
    viewport=page.viewport_size
    assert viewport is not None
    def visible_in_view():
        if not locator.is_visible():
            return False
        box=locator.bounding_box()
        return box is not None and (
            0 < box["x"]+box["width"]/2 < viewport["width"] and
            0 < box["y"]+box["height"]/2 < viewport["height"])
    for _ in range(6):
        if visible_in_view():
            return
        page.mouse.move(viewport["width"]//2, viewport["height"]//2)
        page.mouse.wheel(0,direction*320)
        page.wait_for_timeout(120)  # allow the actual wheel movement to settle
    # Existing exact locator assertion/action follows; no new wait budget.


def _journal_fill(page,label,operation,step,name,value,*,lookup_direction=None):
    field=page.get_by_role("textbox",name=name,exact=True)
    if lookup_direction is not None:
        _journal_stage(label,operation,"ID_SCROLL",
            lambda:_scroll_public(page,field,lookup_direction))
    _journal_stage(label,operation,step+"_VISIBLE",
        lambda:field.wait_for(timeout=15000))
    _journal_stage(label,operation,step+"_FOCUS",field.click)
    def enter():
        page.keyboard.press("Control+A")
        page.keyboard.insert_text(value)
    _journal_stage(label,operation,step+"_ENTER",enter)


def _visual_ocr_flags(text):
    # Closed synthetic assertions only; OCR text is never emitted.
    normal=" ".join(text.casefold().split())
    return (
        ("AMOUNT", bool(re.search(r"(?<![\d.])7\.83\s*mmol\s*/\s*l(?![a-z])",normal))),
        ("CONTEXT_DETAIL", bool(re.search(r"\bdescription\s*:\s*fictitious\s+breakfast\b",normal))),
        ("MISSING", "no reading for this identifier" in normal),
        ("INVALID", "check the entered information" in normal),
        ("PARTIAL", "partial history" in normal),
    )


def _capture_public_a_post_read(page):
    # Only called after first failing A read in exact synthetic runner.
    # In-memory viewport OCR; no artifact, screenshot file or raw OCR output.
    try:
        engine=shutil.which("tesseract")
        if engine is None:
            print("D1_RELEASE_VISUAL_A_OCR_UNAVAILABLE",flush=True)
            return
        def public_vault_view():
            url=urlsplit(page.url)
            return ((url.scheme,url.netloc)==("https",HOST)
                and page.get_by_text("Verified local vault",exact=True).is_visible()
                and page.locator('input[data-d2-native="email"]').count()==0
                and page.locator('input[data-d2-native="password"]').count()==0)
        if not public_vault_view():
            print("D1_RELEASE_VISUAL_A_OCR_UNAVAILABLE",flush=True)
            return
        masks=[page.get_by_role("textbox",name=name,exact=True)
            for name in ("Reading ID","Glucose reading","Meal description")]
        def observe(view):
            # Recheck same-origin and native signed-in UI before EVERY capture.
            if not public_vault_view():
                print(f"D1_RELEASE_VISUAL_A_OCR_{view}_UNAVAILABLE",flush=True)
                return
            # Playwright returns only this masked viewport's PNG bytes.
            # The mask is not proof of glyph removal; fixtures are synthetic.
            png=page.screenshot(full_page=False,mask=masks,
                mask_color="#202020",timeout=15000)
            # Post-capture size check, not a strict allocation-time cap.
            assert 0<len(png)<=8*1024*1024
            if not public_vault_view():
                print(f"D1_RELEASE_VISUAL_A_OCR_{view}_UNAVAILABLE",flush=True)
                return
            result=subprocess.run([engine,"stdin","stdout","-l","eng","--psm","6"],
                input=png,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                timeout=10,check=False)
            # Post-process size check, not a strict stdout allocation cap.
            if result.returncode!=0 or not 0<len(result.stdout)<=65536:
                print(f"D1_RELEASE_VISUAL_A_OCR_{view}_UNAVAILABLE",flush=True)
                return
            # Only five fixed booleans leave this process. OCR is diagnostic,
            # not an alternative passing assertion nor a clinical proof.
            for flag,present in _visual_ocr_flags(result.stdout.decode("utf-8",errors="replace")):
                print(f"D1_RELEASE_VISUAL_A_OCR_{view}_{flag}_{int(present)}",flush=True)
        observe("BOTTOM")
        if not public_vault_view():
            print("D1_RELEASE_VISUAL_A_OCR_LOOKUP_UNAVAILABLE",flush=True)
            return
        heading=page.get_by_text("Look up reading",exact=True)
        _scroll_public(page,heading,-1)
        if heading.is_visible():
            observe("LOOKUP")
        else:
            print("D1_RELEASE_VISUAL_A_OCR_LOOKUP_UNAVAILABLE",flush=True)
    except Exception:
        # Preserve original read failure and reveal no OCR/error text.
        print("D1_RELEASE_VISUAL_A_OCR_UNAVAILABLE",flush=True)


def _read(page,reading_id,expected,description=None,*,label,operation,lookup_direction=1):
    _journal_fill(page,label,operation,"ID","Reading ID",reading_id,
        lookup_direction=lookup_direction)
    submit=page.get_by_role("button",name="Read",exact=True)
    _journal_stage(label,operation,"READ_SCROLL",lambda:_scroll_public(page,submit,1))
    _journal_stage(label,operation,"SUBMIT",submit.click)
    if expected is None:
        missing=page.get_by_text("No reading for this identifier.",exact=True)
        _journal_stage(label,operation,"MISSING_SCROLL",lambda:_scroll_public(page,missing,1))
        _journal_stage(label,operation,"MISSING",lambda:missing.wait_for(timeout=15000))
    else:
        value=page.get_by_text(expected,exact=True)
        _journal_stage(label,operation,"VALUE_SCROLL",lambda:_scroll_public(page,value,1))
        try:
            _journal_stage(label,operation,"VALUE",lambda:value.wait_for(timeout=15000))
        except Exception:
            if label=="A" and operation=="CREATED_READ":
                _capture_public_a_post_read(page)
            raise
        if description is not None:
            detail=page.get_by_text('Description : '+description,exact=True)
            _journal_stage(label,operation,"DESCRIPTION_SCROLL",lambda:_scroll_public(page,detail,1))
            _journal_stage(label,operation,"DESCRIPTION",lambda:detail.wait_for(timeout=15000))


def _create(page,value,unit,expected,description=None,*,label):
    operation="CREATE"
    glucose=page.get_by_role("textbox",name="Glucose reading",exact=True)
    _journal_stage(label,operation,"GLUCOSE_SCROLL",lambda:_scroll_public(page,glucose,-1))
    _journal_fill(page,label,operation,"GLUCOSE","Glucose reading",value)
    _journal_stage(label,operation,"UNIT",lambda:_choice_chip(page,unit))
    if description is not None:
        _journal_stage(label,operation,"CONTEXT",
            lambda:page.get_by_text('Optional context',exact=True).click())
        _journal_fill(page,label,operation,"MEAL","Meal description",description)
        # Parent owns the controller; closing the tile does not clear its text.
        context=page.get_by_text("Optional context",exact=True)
        _journal_stage(label,operation,"CONTEXT_SCROLL",lambda:_scroll_public(page,context,-1))
        _journal_stage(label,operation,"CONTEXT_CLOSE",context.click)
        meal=page.get_by_role("textbox",name="Meal description",exact=True)
        _journal_stage(label,operation,"MEAL_HIDDEN",lambda:meal.wait_for(state="hidden",timeout=15000))
    save=page.get_by_role("button",name="Save reading",exact=True)
    _journal_stage(label,operation,"SAVE_SCROLL",lambda:_scroll_public(page,save,1))
    _journal_stage(label,operation,"SAVE",save.click)
    # Use the same normal Text confirmation that passed R2-R5.
    # Exact matching is applied to the entire public message below.
    confirmation=page.get_by_text("Reading saved locally.",exact=False)
    try:
        _journal_stage(label,operation,"SAVED",
            lambda:confirmation.wait_for(timeout=30000))
    except Exception:
        for msg,code in (("Check the entered information.","INVALID"),
                ("Already present; no new write.","DUPLICATE"),
                ("Conflict: existing reading preserved.","CONFLICT"),
                ("Verified local vault","VAULT")):
            if page.get_by_text(msg,exact=True).is_visible():
                print(f"D1_RELEASE_JOURNAL_{label}_{operation}_{code}_VISIBLE",flush=True)
        raise
    receipt_pattern=re.compile(r"^Reading saved locally\. Reading receipt: ("+UUID.pattern[1:-1]+r")$")
    def visible_receipt():
        assert confirmation.count()==1 and confirmation.is_visible()
        # The same proof-bearing visible Text, not a separate widget.
        # Read its normal public accessible text, never a hidden value.
        label_text=confirmation.inner_text().strip()
        if not label_text:
            label_text=(confirmation.get_attribute("aria-label") or "").strip()
        match=receipt_pattern.fullmatch(label_text)
        assert match is not None
        return match.group(1)
    reading_id=_journal_stage(label,operation,"RECEIPT_ID",visible_receipt)
    _read(page,reading_id,expected,description,label=label,operation="CREATED_READ")
    return reading_id


def _lock(page,label):
    lock=page.get_by_role("button",name="Lock and sign out",exact=True)
    _journal_stage(label,"LOCK","BUTTON_SCROLL",lambda:_scroll_public(page,lock,-1))
    _journal_stage(label,"LOCK","BUTTON",lock.click)
    page.get_by_role("button",name="Sign in",exact=True).wait_for(timeout=30000)
    assert page.get_by_text("Verified local vault",exact=True).count()==0


def test_actual_product_release_ui(settings):
    assert os.environ.get("GITHUB_ACTIONS")=="true"
    assert os.environ.get("GITHUB_REPOSITORY")=="lafabriquedapollon-cpu/IAMINA-D1-PUBLIC-SYNTHETIC-QA"
    assert os.environ.get("D1_COMMON_QA_RUNNER")=="1" and os.geteuid()!=0
    settings.IAMINA_D1_HTTP_MODE="admission"
    settings.IAMINA_D1_WEB_ORIGIN=ORIGIN
    settings.IAMINA_D1_PROVISION_QUALIFICATION=True
    settings.ALLOWED_HOSTS=[HOST]
    settings.CORS_ALLOWED_ORIGINS=[ORIGIN]
    assert settings.MIDDLEWARE[0]=="core.middleware.d1_http_quarantine.D1HttpQuarantineMiddleware"
    users=_fixture_users()
    settings.IAMINA_D1_PROVISION_QUALIFICATION=False
    settings.IAMINA_D1_WEBAUTHN_HTTP_ENABLED=True
    settings.IAMINA_D1_PRODUCT_INITIAL_ENABLED=True
    settings.IAMINA_D1_PRODUCT_HTTP_ENABLED=True
    # No rate-limit overrides, no server registration endpoint, no fake grant.
    out,files=_build_product()
    native=get_wsgi_application()
    app=_compose_roles(_static_boot_application(out,files),native,files)
    tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version=ssl.TLSVersion.TLSv1_2
    tls.load_cert_chain(_runner_path("D1_QA_TLS_CERT"),_runner_path("D1_QA_TLS_KEY"))
    server=make_server("127.0.0.1",8443,app,server_class=_LocalTLS,handler_class=_SecureRequest)
    server.socket=tls.wrap_socket(server.socket,server_side=True)
    thread=threading.Thread(target=server.serve_forever,daemon=True)
    thread.start()
    print("D1_RELEASE_TLS_SERVER_PASS",flush=True)
    try:
        with sync_playwright() as pw:
            browser=pw.chromium.launch(channel="chrome",headless=True,chromium_sandbox=True)
            try:
                context=browser.new_context(ignore_https_errors=False,service_workers="block",locale="en-US")
                outside=[]
                def guard(route):
                    u=urlsplit(route.request.url)
                    if (u.scheme,u.netloc)==("https",HOST):
                        route.continue_()
                    else:
                        outside.append(True);route.abort()
                context.route("**/*",guard)
                try:
                    page=context.new_page()
                    cdp=context.new_cdp_session(page)
                    cdp.send("WebAuthn.enable")
                    try:
                        cdp.send("WebAuthn.addVirtualAuthenticator", {"options":{
                            "protocol":"ctap2","ctap2Version":"ctap2_1","transport":"internal",
                            "hasResidentKey":True,"hasUserVerification":True,"isUserVerified":True,
                            "automaticPresenceSimulation":True,"hasPrf":True}})
                    except Exception:
                        print("D1_RELEASE_CDP_PRF_UNAVAILABLE",flush=True)
                        raise
                    print("D1_RELEASE_CDP_PRF_CONFIGURED",flush=True)
                    # A CDP configuration ACK is NOT PRF success. The normal
                    # product must obtain and validate actual PRF from its
                    # server-challenged assertion before showing verified vault.
                    ids={}
                    for user,label,initial in ((users[0],"A",True),(users[1],"B",True),(users[0],"RETURN_A",False)):
                        statuses={}
                        stage="NAV"
                        def observe(r):
                            u=urlsplit(r.url)
                            if (u.scheme,u.netloc)==("https",HOST) and u.path.startswith("/api/v1/"):
                                statuses.setdefault(u.path,[]).append(r.status)
                                route_names={LOGIN:"LOGIN",LOGOUT:"LOGOUT",EB:"ENROLL_BEGIN",EF:"ENROLL_FINISH",
                                    IB:"INITIAL_BEGIN",IF:"INITIAL_FINISH",OB:"OPEN_BEGIN",OF:"OPEN_FINISH"}
                                name=route_names.get(u.path)
                                if name is not None and 100<=r.status<=599:
                                    print(f"D1_RELEASE_HTTP_{label}_{name}_{r.status}",flush=True)
                        page.on("response",observe)
                        try:
                            response=page.goto(ORIGIN+"/",wait_until="load",timeout=30000)
                            assert response is not None and response.status==200
                            _semantics(page)
                            stage="NATIVE_PRODUCT"
                            _login(page,user,initial,label)
                            assert statuses.get(LOGIN)==[200]
                            if initial:
                                assert all(statuses.get(p)==[200] for p in (EB,EF,IB,IF))
                                assert not any(p in statuses for p in (OB,OF))
                            else:
                                assert all(statuses.get(p)==[200] for p in (OB,OF))
                                assert not any(p in statuses for p in (EB,EF,IB,IF))
                            print("D1_RELEASE_"+label+"_NATIVE_VAULT_PASS",flush=True)
                            stage="JOURNAL"
                            if label=="A":
                                ids["A"]=_create(page,"7.83","mmol/L","7.83 mmol/L","Fictitious breakfast — فطور",label=label)
                            elif label=="B":
                                _read(page,ids["A"],None,label=label,operation="ISOLATION_READ")
                                ids["B"]=_create(page,"142","mg/dL",re.compile(r"^142(?:\.0)? mg/dL$"),label=label)
                                assert ids["B"]!=ids["A"]
                            else:
                                _read(page,ids["A"],"7.83 mmol/L","Fictitious breakfast — فطور",label=label,operation="RETURN_READ")
                                _read(page,ids["B"],None,label=label,operation="ISOLATION_READ",lookup_direction=-1)
                            print("D1_RELEASE_"+label+"_JOURNAL_UI_PASS",flush=True)
                            stage="LOCK"
                            _lock(page,label)
                            assert len(statuses.get(LOGOUT,[]))==1 and 200<=statuses[LOGOUT][0]<300
                            assert not outside
                            print("D1_RELEASE_"+label+"_LOCK_PASS",flush=True)
                        except Exception as exc:
                            kind=type(exc).__name__
                            if kind not in {"AssertionError","TimeoutError","Error","TargetClosedError",
                                            "TypeError","RuntimeError","DatabaseError"}:
                                kind="OTHER"
                            print("D1_RELEASE_FAIL_"+label+"_"+stage+"_"+kind,flush=True)
                            raise
                        finally:
                            page.remove_listener("response",observe)
                    # The CDP authenticator belongs to the page target. Never
                    # export/re-import keys solely to claim physical reopening.
                    page.close()
                    assert page.is_closed()
                    print("D1_RELEASE_PHYSICAL_TAB_REOPEN_NOT_QUALIFIED",flush=True)
                finally:
                    context.close()
            finally:
                browser.close()
    finally:
        server.shutdown();thread.join(timeout=5);server.server_close()
    for user in users:
        assert D1ProductInitialConsumption.objects.filter(owner_id=user.pk).count()==1
        assert D1AccountBirth.objects.filter(owner_id=user.pk,provision_started=True,held=False).exists()
    assert D1ProductInitialConsumption.objects.filter(owner_id__in=[u.pk for u in users]).count()==2
    print("D1_RELEASE_IRREVERSIBLE_CONSUMPTION_PASS",flush=True)
    print("D1_RELEASE_RELOAD_UI_PERSISTENCE_PASS",flush=True)
    # Explicit scope: shown value/unit and stable UUID, isolation, lock/reload.
    # No claim all 21 non-visible payload fields or positive tab reopen proved.
    print("D1_RELEASE_ALL_21_FIELDS_NOT_QUALIFIED",flush=True)
