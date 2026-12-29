"""Ordinary IAMINA Dev sign-in, real main.dart and native Django backend.
Synthetic account fixture only; no test-only native authority, vault, or patient route.
"""
import os
import hashlib
import json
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

ORIGIN="https://iamina-web.example.invalid"
HOST="iamina-web.example.invalid"
pytestmark=pytest.mark.django_db(transaction=True)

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
    _qualification(ORIGIN)
    model=get_user_model()
    assert not model.objects.filter(pk__gte=900001).exists()
    # Only the disposable fixture DB allocator is set BEFORE native birth.
    # No post-birth rewrite, remap, existing account, or product data.
    with connection.cursor() as cursor:
        cursor.execute("SELECT pg_get_serial_sequence(%s,%s)",[model._meta.db_table,model._meta.pk.column])
        sequence=cursor.fetchone()[0]
        assert sequence
        cursor.execute("SELECT setval(%s::regclass,900001,false)",[sequence])
    users=(birth.create("d1-common-a"),)
    assert tuple(u.pk for u in users)==(900001,)
    return users


def _static_boot_application(build_root, build_files):
    from mimetypes import guess_type
    root=build_root.resolve(strict=True)
    allow={"/"+name for name in build_files}
    def app(environ,start_response):
        method=environ["REQUEST_METHOD"]
        if method not in ("GET","HEAD"):
            start_response("405 Method Not Allowed",[("Content-Length","0")])
            return [b""]
        path=environ["PATH_INFO"]
        path="/index.html" if path=="/" else path
        if path not in allow:
            start_response("404 Not Found",[("Content-Length","0")])
            return [b""]
        file=(root/path.removeprefix("/")).resolve(strict=True)
        if not file.is_relative_to(root) or not file.is_file():
            start_response("404 Not Found",[("Content-Length","0")])
            return [b""]
        content=file.read_bytes()
        content_type={".mjs":"text/javascript",".js":"text/javascript",".wasm":"application/wasm"}.get(file.suffix) or guess_type(file.name)[0] or "application/octet-stream"
        start_response("200 OK",[("Content-Type",content_type),
            ("Content-Length",str(len(content))),("Cache-Control","no-store"),
            ("X-Content-Type-Options","nosniff")])
        return [content if method=="GET" else b""]
    return app


def _compose_dev_roles(static,native,build_files):
    assets={"/"+name for name in build_files}|{"/"}
    native_paths={("POST","/api/v1/auth/login"),("POST","/api/v1/auth/logout"),
                  ("GET","/api/v1/health"),
                  ("POST","/api/v1/d1/webauthn/enroll/begin"),
                  ("POST","/api/v1/d1/webauthn/enroll/finish"),
                  ("POST","/api/v1/d1/product/initial/prepare"),
                  ("POST","/api/v1/d1/product/initial/begin"),
                  ("POST","/api/v1/d1/product/initial/consume"),
                  ("POST","/api/v1/d1/product/existing/begin"),
                  ("POST","/api/v1/d1/product/existing/verify")}
    def app(environ,start_response):
        method,path=environ["REQUEST_METHOD"],environ["PATH_INFO"]
        if method in ("GET","HEAD") and path in assets:
            return static(environ,start_response)
        if not environ.get("QUERY_STRING") and (method,path) in native_paths:
            return native(environ,start_response)
        start_response("404 Not Found",[("Content-Length","0"),("Cache-Control","no-store")])
        return [b""]
    return app

def _build_actual_main():
    source=Path(os.environ["D1_QA_FRONTEND_ROOT"]).resolve(strict=True)
    out=Path(os.environ["RUNNER_TEMP"])/"d12-pwa-n"
    assert not out.exists()
    print("D1_PHASE_COMPILE_BEGIN",flush=True)
    build_result=subprocess.run(["flutter","build","web","--release","--no-pub",
        "--no-wasm-dry-run","--no-web-resources-cdn","--base-href=/",
        "--target=lib/main.dart",f"--output={out}",
        "--dart-define=IAMINA_D1_CUTOVER_CANDIDATE=true",
        "--dart-define=IAMINA_D1_DEV_QA_SIGN_IN=true",
        "--dart-define=ENABLE_FIREBASE_MIGRATION=false",
        "--dart-define=IAMINA_REMOTE_ACCOUNT_SIGN_IN=true",
        "--dart-define=IAMINA_REMOTE_ACCOUNT_ENROLLMENT=false",
        f"--dart-define=API_BASE_URL={ORIGIN}"],
        cwd=source,check=False,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    print(f"D12_PROTECTED_COMPILER_EXIT {build_result.returncode}",flush=True)
    build_result.check_returncode()
    files=tuple(sorted(str(p.relative_to(out)) for p in out.rglob("*") if p.is_file()))
    assert "index.html" in files and "main.dart.js" in files
    entries=[{"path":name,"bytes":(out/name).stat().st_size,"sha256":hashlib.sha256((out/name).read_bytes()).hexdigest()} for name in files]
    digest=hashlib.sha256(json.dumps(entries,sort_keys=True,separators=(",",":")).encode()).hexdigest()
    print(f"D12_PROTECTED_N_MANIFEST {len(files)} {digest}",flush=True)
    assert len(files)==68 and digest=="995ed58a53e3c3df75c02a84effa2ad47b79ee65e7cb18bddc5314e27c913694"
    print("D12_PROTECTED_EXACT_N_MANIFEST_PASS",flush=True)
    print("D1_PHASE_COMPILE_PASS",flush=True)
    return out,files

def test_d12_protected_recovery(settings):
    assert os.environ.get("GITHUB_ACTIONS")=="true"
    assert os.environ.get("GITHUB_REPOSITORY")=="lafabriquedapollon-cpu/IAMINA-D1-PUBLIC-SYNTHETIC-QA"
    assert os.environ.get("D1_COMMON_QA_RUNNER")=="1" and os.geteuid()!=0
    settings.IAMINA_D1_HTTP_MODE="admission"
    settings.IAMINA_D1_WEB_ORIGIN=ORIGIN
    settings.IAMINA_D1_PROVISION_QUALIFICATION=True
    settings.ALLOWED_HOSTS=[HOST]
    settings.CORS_ALLOWED_ORIGINS=[ORIGIN]
    assert settings.MIDDLEWARE[0]=="core.middleware.d1_http_quarantine.D1HttpQuarantineMiddleware"
    _qualification(ORIGIN)
    users=_fixture_users()
    # Qualification flag was used only for the existing synthetic birth fixture.
    # Runtime is the official product-only namespace, never its authority.
    settings.IAMINA_D1_PROVISION_QUALIFICATION=False
    settings.IAMINA_D1_WEBAUTHN_HTTP_ENABLED=True
    settings.IAMINA_D1_PRODUCT_INITIAL_ENABLED=True
    out,files=_build_actual_main()
    native=get_wsgi_application()  # Actual product URLconf and quarantine only.
    app=_compose_dev_roles(_static_boot_application(out,files),native,files)
    tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version=ssl.TLSVersion.TLSv1_2
    tls.load_cert_chain(_runner_path("D1_QA_TLS_CERT"),_runner_path("D1_QA_TLS_KEY"))
    server=make_server("127.0.0.1",8443,app,server_class=_LocalTLS,handler_class=_SecureRequest)
    server.socket=tls.wrap_socket(server.socket,server_side=True)
    thread=threading.Thread(target=server.serve_forever,daemon=True)
    thread.start()
    print("D1_PHASE_DEV_SERVER_PASS",flush=True)
    try:
        with sync_playwright() as pw:
            browser=pw.chromium.launch(channel="chrome",headless=True,chromium_sandbox=True)
            try:
                # One actual browser context and origin; ordinary tab close and
                # reopen for A -> B -> A. No site storage deletion or reset.
                context=browser.new_context(ignore_https_errors=False,service_workers="allow",locale="en-US")
                outside=[]
                def guard(route):
                    u=urlsplit(route.request.url)
                    if (u.scheme,u.netloc)==("https",HOST):
                        route.continue_()
                    else:
                        outside.append(True)
                        route.abort()
                context.route("**/*",guard)
                try:
                    page=context.new_page()
                    # Official Chrome virtual authenticator for isolated synthetic
                    # accounts only. No export, import or reuse of private keys.
                    cdp=context.new_cdp_session(page)
                    cdp.send("WebAuthn.enable")
                    cdp.send("WebAuthn.addVirtualAuthenticator", {"options":{
                        "protocol":"ctap2","ctap2Version":"ctap2_1","transport":"internal",
                        "hasResidentKey":True,"hasUserVerification":True,"isUserVerified":True,
                        "automaticPresenceSimulation":True,"hasPrf":True}})
                    print("D1_PHASE_CDP_PRF_AUTHENTICATOR_PASS",flush=True)
                    first_done=None
                    for user,label,phase in ((users[0],"A","A"),(users[0],"A","RETURN_A")):
                        if phase=="RETURN_A":
                            # Respect the actual 8 / 600s account budget.
                            # No reset, configuration adjustment or bypass.
                            remaining=max(0,601-(time.monotonic()-first_done))
                            if remaining: time.sleep(remaining)
                            context.set_offline(False)
                            cdp.send("Network.emulateNetworkConditions", {"offline":False,"latency":0,
                                "downloadThroughput":-1,"uploadThroughput":-1})
                            page.wait_for_function("navigator.onLine === true",timeout=10000)
                            print("D12_PROTECTED_CONNECTIVITY_RESTORED",flush=True)
                        statuses={}
                        seen=set()
                        marker=f"D1_DEV_PRODUCT_{label}_LOCAL_READ_PASS"
                        locked=f"D1_DEV_PRODUCT_{label}_LOCK_PASS"
                        stage="NAV"
                        trace_markers={"D1_TRACE_AUTH_OK","D1_TRACE_PREPARE_START","D1_TRACE_PREPARE_OK","D1_TRACE_ENROLL_OK",
                            "D1_TRACE_NATIVE_BEGIN_OK","D1_TRACE_PRF_OK","D1_TRACE_NATIVE_VERIFY_OK","D1_TRACE_NATIVE_REFUSED",
                            "D1_TRACE_LOCAL_META","D1_TRACE_ENVELOPE_CREATED","D1_TRACE_LOCAL_CREATED","D1_TRACE_META_READY",
                            "D1_TRACE_EXISTING_ENVELOPE","D1_TRACE_LEASE_READY","D1_TRACE_RUNTIME_OPEN","D1_TRACE_RUNTIME_READ",
                            "D1_TRACE_DART_REFUSED","D1_TRACE_BRIDGE_REFUSED"}
                        route_labels={"/api/v1/auth/login":"LOGIN","/api/v1/auth/logout":"LOGOUT",
                            "/api/v1/d1/product/initial/prepare":"PREPARE","/api/v1/d1/webauthn/enroll/begin":"ENROLL_BEGIN",
                            "/api/v1/d1/webauthn/enroll/finish":"ENROLL_FINISH",
                            "/api/v1/d1/product/initial/begin":"INITIAL_BEGIN","/api/v1/d1/product/initial/consume":"INITIAL_CONSUME",
                            "/api/v1/d1/product/existing/begin":"EXISTING_BEGIN","/api/v1/d1/product/existing/verify":"EXISTING_VERIFY"}
                        def console(msg):
                            if msg.text in (marker,locked) or msg.text in trace_markers:
                                seen.add(msg.text)
                                print(msg.text,flush=True)
                        def observe_response(response):
                            u=urlsplit(response.url)
                            if (u.scheme,u.netloc)==("https",HOST) and u.path.startswith("/api/v1/"):
                                statuses.setdefault(u.path,[]).append(response.status)
                                if u.path in route_labels and 100<=response.status<=599:
                                    print(f"D1_TRACE_HTTP_{route_labels[u.path]}_{response.status}",flush=True)
                        page.on("console",console)
                        page.on("response",observe_response)
                        try:
                            response=page.goto(ORIGIN+"/",wait_until="load",timeout=30000)
                            assert response is not None and response.status==200
                            print("D1_PHASE_DEV_DOCUMENT_PASS",flush=True)
                            page.wait_for_selector("flutter-view, flt-glass-pane",timeout=60000)
                            placeholder=page.locator("flt-semantics-placeholder")
                            placeholder.wait_for(state="attached",timeout=30000)
                            placeholder.evaluate("(element) => element.click()")
                            sign=page.get_by_role("button",name="Sign in",exact=True)
                            sign.wait_for(timeout=15000)
                            page.wait_for_function("""async ()=>{
                              const r=await navigator.serviceWorker.getRegistration();
                              if(!r?.active||r.active.state!=='activated'||
                                navigator.serviceWorker.controller?.scriptURL!==location.origin+'/iamina_service_worker.js')return false;
                              return (await caches.keys()).filter(x=>x.startsWith('iamina-app-shell-')).join(',')==='iamina-app-shell-0.1.1+4';
                            }""",timeout=60000)
                            sign.click()
                            email=page.locator('input[data-d2-native="email"]')
                            password=page.locator('input[data-d2-native="password"]')
                            email.wait_for(timeout=15000)
                            password.wait_for(timeout=15000)
                            email.fill(user.email);password.fill(birth.PASSWORD)
                            print("D1_PHASE_DEV_FORM_PASS",flush=True)
                            stage="SUBMIT"
                            sign.click()
                            print("D1_TRACE_SUBMIT_CLICKED",flush=True)
                            stage="LOCAL_PROOF"
                            page.get_by_text("Local vault verified.",exact=True).wait_for(timeout=120000)
                            stage="LOCAL_MARKER"
                            assert marker in seen
                            def one(path):
                                assert statuses.get(path)==[200], path
                            stage="HTTP_RESULTS"
                            one("/api/v1/auth/login")
                            one("/api/v1/d1/product/existing/begin")
                            one("/api/v1/d1/product/existing/verify")
                            if phase!="RETURN_A":
                                for path in ("/api/v1/d1/product/initial/prepare",
                                             "/api/v1/d1/webauthn/enroll/begin",
                                             "/api/v1/d1/webauthn/enroll/finish",
                                             "/api/v1/d1/product/initial/begin",
                                             "/api/v1/d1/product/initial/consume"):
                                    one(path)
                            else:
                                assert not any("initial/" in path or "enroll/" in path for path in statuses)
                            stage="LOCK"
                            page.get_by_role("button",name="Lock and sign out",exact=True).click()
                            page.get_by_role("button",name="Sign in",exact=True).wait_for(timeout=30000)
                            assert locked in seen
                            assert len(statuses.get("/api/v1/auth/logout",[]))==1
                            assert 200<=statuses["/api/v1/auth/logout"][0]<300
                            assert not outside
                            print(f"D1_PRODUCT_E2E_{phase}_LOCAL_READ_LOCK_PASS",flush=True)
                            if phase=="A":
                                first_done=time.monotonic()
                                stage="OFFLINE_DENY"
                                context.set_offline(True)
                                # Standard Chromium target-level network emulation;
                                # no modification to credentials, storage or app.
                                cdp.send("Network.emulateNetworkConditions", {"offline":True,"latency":0,
                                    "downloadThroughput":-1,"uploadThroughput":-1})
                                print("D12_OFFLINE_CDP_NETWORK_APPLIED",flush=True)
                                page.wait_for_function("navigator.onLine === false",timeout=10000)
                                response=page.reload(wait_until="load",timeout=60000)
                                print(f"D12_OFFLINE_RELOAD_STATUS {response.status if response else 0}",flush=True)
                                assert response and response.status==200
                                page.wait_for_selector("flutter-view, flt-glass-pane",timeout=60000)
                                print("D12_OFFLINE_FLUTTER_VIEW_PASS",flush=True)
                                placeholder=page.locator("flt-semantics-placeholder")
                                placeholder.wait_for(state="attached",timeout=30000)
                                placeholder.evaluate("(element) => element.click()")
                                sign=page.get_by_role("button",name="Sign in",exact=True)
                                sign.wait_for(timeout=15000)
                                print("D12_OFFLINE_GUEST_SIGN_IN_PASS",flush=True)
                                online=page.evaluate("navigator.onLine")
                                print("D12_OFFLINE_NETWORK_FLAG "+("OFFLINE" if online is False else "ONLINE_OR_UNKNOWN"),flush=True)
                                assert online is False
                                # Actual network denial, independent of the flag:
                                # the approved public health endpoint is never cached.
                                probe=page.evaluate("""async ()=>{
                                  try{
                                    const r=await fetch('/api/v1/health',{cache:'no-store'});
                                    return {denied:false,status:r.status};
                                  }catch(error){return {denied:true,status:0};}
                                }""")
                                print(f"D12_OFFLINE_HEALTH_PROBE {int(probe['denied'])} {probe['status']}",flush=True)
                                assert probe=={"denied":True,"status":0}
                                vault=page.get_by_text("Local vault verified.",exact=True)
                                count=vault.count()
                                visible=sum(1 for item in vault.all() if item.is_visible())
                                print(f"D12_OFFLINE_PROTECTED_UI {count} {visible}",flush=True)
                                assert count==0
                                print("D12_PROTECTED_OFFLINE_GUEST_ONLY",flush=True)
                                # Ordinary sign-in with the same QA fixture must
                                # not establish authority while offline.
                                before=dict((k,list(v)) for k,v in statuses.items())
                                sign.click()
                                email=page.locator('input[data-d2-native="email"]')
                                password=page.locator('input[data-d2-native="password"]')
                                email.wait_for(timeout=15000);password.wait_for(timeout=15000)
                                email.fill(user.email);password.fill(birth.PASSWORD)
                                sign.click()
                                page.get_by_text("Identity not confirmed. Try again.",exact=True).wait_for(timeout=30000)
                                assert statuses==before
                                assert page.get_by_text("Local vault verified.",exact=True).count()==0
                                print("D12_PROTECTED_OFFLINE_DENIED",flush=True)
                            else:
                                print("D12_PROTECTED_ONLINE_EXISTING_RECOVERY_PASS",flush=True)
                        except Exception as exc:
                            kind=type(exc).__name__
                            if kind not in {"AssertionError","TimeoutError","Error","TargetClosedError","TypeError","RuntimeError","DatabaseError"}:
                                kind="OTHER"
                            print(f"D1_TRACE_FAIL_{stage}_{kind}",flush=True)
                            raise
                        finally:
                            page.remove_listener("console",console)
                            page.remove_listener("response",observe_response)
                    # Document reload/new navigation kept the same legitimate virtual
                    # authenticator target without reading/exporting private keys.
                    page.close()
                    assert page.is_closed()
                    # We deliberately do not transfer authenticator keys across
                    # target closure. Actual post-tab-close positive unlock
                    # needs an authenticator that remains natively available.
                    print("D1_PRODUCT_E2E_PHYSICAL_TAB_REOPEN_NOT_QUALIFIED",flush=True)
                finally:
                    context.close()
            finally:
                browser.close()
    finally:
        server.shutdown()
        thread.join(timeout=5)
        server.server_close()
    # Playwright's sync API maintains an active asyncio loop on this thread.
    # Verify the same actual DB only after its context has closed, without
    # weakening Django's async-safety protection or any runtime assertion.
    for user in users:
        assert D1ProductInitialConsumption.objects.filter(owner_id=user.pk).count()==1
        assert D1AccountBirth.objects.filter(owner_id=user.pk,provision_started=True,held=False).exists()
    assert D1ProductInitialConsumption.objects.filter(owner_id__in=[u.pk for u in users]).count()==1
    print("D12_PROTECTED_ONE_CONSUMPTION_PASS",flush=True)
    print("D12_PROTECTED_RECOVERY_POSITIVE_OFFLINE_NOT_QUALIFIED",flush=True)
