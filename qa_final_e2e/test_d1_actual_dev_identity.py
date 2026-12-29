"""Ordinary IAMINA Dev sign-in, real main.dart and native Django backend.
Synthetic account fixture only; no test-only native authority, vault, or patient route.
"""
import os
import ssl
import subprocess
import threading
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
    users=(birth.create("d1-common-a"),birth.create("d1-common-b"))
    assert tuple(u.pk for u in users)==(900001,900002)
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
                  ("GET","/api/v1/health")}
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
    out=Path(os.environ["RUNNER_TEMP"])/"d1-actual-dev-main"
    assert not out.exists()
    print("D1_PHASE_COMPILE_BEGIN",flush=True)
    subprocess.run(["flutter","build","web","--release","--no-pub",
        "--no-wasm-dry-run","--no-web-resources-cdn","--base-href=/",
        "--target=lib/main.dart",f"--output={out}",
        "--dart-define=IAMINA_D1_CUTOVER_CANDIDATE=true",
        "--dart-define=IAMINA_D1_DEV_QA_SIGN_IN=true",
        "--dart-define=ENABLE_FIREBASE_MIGRATION=false",
        "--dart-define=IAMINA_REMOTE_ACCOUNT_SIGN_IN=true",
        "--dart-define=IAMINA_REMOTE_ACCOUNT_ENROLLMENT=false",
        f"--dart-define=API_BASE_URL={ORIGIN}"],
        cwd=source,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    files=tuple(sorted(str(p.relative_to(out)) for p in out.rglob("*") if p.is_file()))
    assert "index.html" in files and "main.dart.js" in files
    print("D1_PHASE_COMPILE_PASS",flush=True)
    return out,files

def test_actual_dev_identity_ui(settings):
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
                context=browser.new_context(ignore_https_errors=False,service_workers="block",locale="en-US")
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
                    for user,label,phase in ((users[0],"A","A"),(users[1],"B","B"),(users[0],"A","RETURN_A")):
                        statuses={"login":[],"logout":[]}
                        seen=set()
                        page=context.new_page()
                        try:
                            marker=f"D1_DEV_IDENTITY_{label}_PASS"
                            refusal=f"D1_DEV_RUNTIME_{label}_UNPROVISIONED_REFUSED"
                            def console(msg):
                                if msg.text in (marker,refusal):
                                    seen.add(msg.text)
                                    print(msg.text,flush=True)
                            def observe_response(response):
                                u=urlsplit(response.url)
                                if (u.scheme,u.netloc)==("https",HOST):
                                    roles={"/api/v1/auth/login":"login","/api/v1/auth/logout":"logout"}
                                    if u.path in roles:
                                        statuses[roles[u.path]].append(response.status)
                            page.on("console",console)
                            page.on("response",observe_response)
                            response=page.goto(ORIGIN+"/",wait_until="load",timeout=30000)
                            assert response is not None and response.status==200
                            print("D1_PHASE_DEV_DOCUMENT_PASS",flush=True)
                            page.wait_for_selector("flutter-view, flt-glass-pane",timeout=60000)
                            print("D1_PHASE_DEV_FLUTTER_VIEW_PASS",flush=True)
                            placeholder=page.locator("flt-semantics-placeholder")
                            placeholder.wait_for(state="attached",timeout=30000)
                            placeholder.evaluate("(element) => element.click()")
                            print("D1_PHASE_DEV_SEMANTICS_PASS",flush=True)
                            sign=page.get_by_role("button",name="Sign in",exact=True)
                            sign.wait_for(timeout=15000)
                            print("D1_PHASE_DEV_UI_PASS",flush=True)
                            sign.click()
                            email=page.locator('input[data-d2-native="email"]')
                            password=page.locator('input[data-d2-native="password"]')
                            email.wait_for(timeout=15000)
                            password.wait_for(timeout=15000)
                            email.fill(user.email);password.fill(birth.PASSWORD)
                            print("D1_PHASE_DEV_FORM_PASS",flush=True)
                            sign.click()
                            page.get_by_text("Identity verified. Vault access is unavailable until local security is validated.",exact=True).wait_for(timeout=30000)
                            assert marker in seen and refusal in seen
                            assert len(statuses["login"])==1 and 200<=statuses["login"][0]<300
                            assert len(statuses["logout"])==1 and 200<=statuses["logout"][0]<300
                            assert not outside
                            print(f"D1_FINAL_E2E_{phase}_IDENTITY_AND_VAULT_BLOCKED",flush=True)
                        finally:
                            page.close()
                            assert page.is_closed()
                finally:
                    context.close()
            finally:
                browser.close()
    finally:
        server.shutdown()
        thread.join(timeout=5)
        server.server_close()
    print("D1_FINAL_E2E_PRF_WRITE_READ_NOT_RUN",flush=True)
    print("D1_FINAL_E2E_HOLD_PRODUCT_PROVISIONING_UNAVAILABLE",flush=True)
