"""Single real synthetic native + Flutter/PRF QA recipe. No product routes."""
import hashlib
import os
import shutil
import ssl
import subprocess
import threading
import types
import sys
from pathlib import Path
from socketserver import ThreadingMixIn
from wsgiref.simple_server import WSGIServer, WSGIRequestHandler, make_server

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from django.contrib.auth import get_user_model
from django.core.wsgi import get_wsgi_application
from django.db import connection
from django.urls import clear_url_caches

from core.d1_provision_authority import _qualification, QualificationAuthority
from core.d1_prf_transport_candidate import CandidateTransport
from core.tests import test_d1_account_birth as birth
from core.tests.qualification.d1_common_origin_fixture_authority import FreshFixtureAuthority
from core.tests.qualification.d1_common_qa_urlconf import build_qa_urlpatterns
from core.tests.qualification.d1_common_origin_browser_harness import run_integrated_common_qa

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
    def log_message(self, *args):
        # No token, credential, receipt or URL logged from browser requests.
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

def _build_frontend(authority):
    source=Path(os.environ["D1_QA_FRONTEND_ROOT"]).resolve(strict=True)
    assert (source/"tool/d1_common_qa_entry.dart").is_file()
    out=Path(os.environ["RUNNER_TEMP"])/"d1-common-flutter-build"
    assert not out.exists()
    key=authority.terminal_public_key().public_bytes(
        serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
    pin=hashlib.sha256(key).hexdigest()
    # The ephemeral host key pin is injected into this one QA compilation,
    # not accepted from a browser request and never a product trust root.
    # QA-only loader observation: preserve product renderer selection and tail.
    bootstrap=source/"web/flutter_bootstrap.js"
    original=bootstrap.read_text(encoding="utf-8")
    original_load="if (IAMINA_APPLE_WEBKIT) {\n  _flutter.loader.load({config: {canvasKitForceCpuOnly: true}});\n} else {\n  _flutter.loader.load();\n}"
    observed_load="const d1BootConfig = IAMINA_APPLE_WEBKIT ? {canvasKitForceCpuOnly: true} : {};\nconst d1BootMark = (stage, state) => console.log('D1_PHASE_' + stage + '_' + state);\nconst d1BootFail = (stage, error) => {\n  const names = ['Error','TypeError','ReferenceError','SyntaxError','SecurityError',\n    'NetworkError','AbortError','CompileError','LinkError','RuntimeError'];\n  const name = names.includes(error?.name) ? error.name : 'OTHER';\n  console.log('D1_BOOT_CATEGORY_' + stage + '_' + name);\n};\nd1BootMark('LOADER','BEGIN');\ntry {\n  Promise.resolve(_flutter.loader.load({\n    config:d1BootConfig,\n    onEntrypointLoaded:async initializer => {\n      d1BootMark('LOADER','PASS');\n      d1BootMark('ENGINE','BEGIN');\n      let runner;\n      try {\n        runner=await initializer.initializeEngine(d1BootConfig);\n        d1BootMark('ENGINE','PASS');\n      } catch(error) { d1BootFail('ENGINE',error); throw error; }\n      d1BootMark('RUNAPP','BEGIN');\n      try { await runner.runApp(); d1BootMark('RUNAPP','PASS'); }\n      catch(error) { d1BootFail('RUNAPP',error); throw error; }\n    }\n  })).catch(error => {d1BootFail('LOADER',error); throw error;});\n} catch(error) { d1BootFail('LOADER',error); throw error; }"
    assert original.count(original_load)==1
    observed=original.replace(original_load,observed_load)
    assert observed.replace(observed_load,original_load)==original
    bootstrap.write_text(observed,encoding="utf-8")
    print("D1_PHASE_COMPILE_BEGIN",flush=True)
    subprocess.run(["flutter","build","web","--release","--no-pub",
        "--no-wasm-dry-run","--no-web-resources-cdn","--base-href=/",
        "--target=tool/d1_common_qa_entry.dart",f"--output={out}",
        "--dart-define=IAMINA_D1_COMMON_ORIGIN_QA=true",
        "--dart-define=IAMINA_D1_CUTOVER_CANDIDATE=true",
        "--dart-define=ENABLE_FIREBASE_MIGRATION=false",
        "--dart-define=IAMINA_REMOTE_ACCOUNT_SIGN_IN=true",
        f"--dart-define=API_BASE_URL={ORIGIN}",
        f"--dart-define=IAMINA_D1_QA_TERMINAL_PUBLIC_KEY_SHA256={pin}"],
        cwd=source,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    print("D1_PHASE_COMPILE_PASS",flush=True)
    # QA-only bootstrap shell, real compiled runtime entry. No product shell,
    # no service worker, no external script or additional route.
    (out/"index.html").write_text(
      '<!doctype html><html><head><meta charset="utf-8"><base href="/">'
      '<meta name="viewport" content="width=device-width,initial-scale=1">'
      '<title>IAMINA isolated QA</title></head><body>'
      '<script src="flutter_bootstrap.js" async></script></body></html>',encoding="utf-8")
    names=("d1_common_origin_browser_gate.mjs","d1_admission_store.mjs",
      "d1_prf_counter_candidate.mjs","d1_prf_guard_bridge_candidate.mjs",
      "d1_prf_lifecycle_candidate.mjs","d1_prf_possession_candidate.mjs",
      "d1_prf_provision_authority_candidate.mjs","d1_prf_transport_candidate.mjs",
      "d1_prf_vault_candidate.mjs")
    for name in names:
        shutil.copyfile(source/"tool"/name,out/name)
    shutil.copyfile(source/"web/d1_webauthn_http.mjs",out/"d1_webauthn_http.mjs")
    files=tuple(sorted(str(p.relative_to(out)) for p in out.rglob("*") if p.is_file()))
    assert "main.dart.js" in files and "flutter_bootstrap.js" in files
    return out,files

def test_real_common_origin_two_owners(settings):
    assert os.environ.get("GITHUB_ACTIONS")=="true"
    assert os.environ.get("D1_COMMON_QA_RUNNER")=="1"
    assert os.geteuid()!=0  # never run Python/Chromium as root
    settings.IAMINA_D1_HTTP_MODE="admission"
    settings.IAMINA_D1_WEB_ORIGIN=ORIGIN
    settings.IAMINA_D1_WEBAUTHN_HTTP_ENABLED=True
    settings.IAMINA_D1_PROVISION_QUALIFICATION=True
    settings.IAMINA_D1_COMMON_FIXTURE_HTTP=True
    settings.ALLOWED_HOSTS=[HOST]
    settings.CORS_ALLOWED_ORIGINS=[ORIGIN]
    _qualification(ORIGIN)
    print("D1_PHASE_PG_BOOTSTRAP_BEGIN",flush=True)
    users=_fixture_users()
    native_key=ec.generate_private_key(ec.SECP256R1())
    native=QualificationAuthority(signing_key=native_key,origin=ORIGIN)
    authority=FreshFixtureAuthority(users)
    transport=CandidateTransport(authority,ORIGIN)
    print("D1_PHASE_PG_BOOTSTRAP_PASS",flush=True)
    out,files=_build_frontend(authority)
    routes=types.ModuleType("d1_isolated_qa_urlconf")
    routes.urlpatterns=build_qa_urlpatterns(native_authority=native,
      vault_transport=transport,build_root=out,build_files=files,
      fixture_emails=tuple(u.email for u in users))
    sys.modules[routes.__name__]=routes
    settings.ROOT_URLCONF=routes.__name__
    clear_url_caches()
    print("D1_PHASE_TLS_SERVER_BEGIN",flush=True)
    print("D1_PHASE_TLS_CERT_LOAD_BEGIN",flush=True)
    cert,key=_runner_path("D1_QA_TLS_CERT"),_runner_path("D1_QA_TLS_KEY")
    ssl_context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ssl_context.minimum_version=ssl.TLSVersion.TLSv1_2
    ssl_context.load_cert_chain(cert,key)
    print("D1_PHASE_TLS_CERT_LOAD_PASS",flush=True)
    print("D1_PHASE_TLS_WSGI_APP_BEGIN",flush=True)
    application=get_wsgi_application()
    print("D1_PHASE_TLS_WSGI_APP_PASS",flush=True)
    print("D1_PHASE_TLS_BIND_BEGIN",flush=True)
    server=make_server("127.0.0.1",8443,application,
        server_class=_LocalTLS,handler_class=_SecureRequest)
    print("D1_PHASE_TLS_BIND_PASS",flush=True)
    print("D1_PHASE_TLS_WRAP_BEGIN",flush=True)
    server.socket=ssl_context.wrap_socket(server.socket,server_side=True)
    print("D1_PHASE_TLS_WRAP_PASS",flush=True)
    print("D1_PHASE_TLS_THREAD_START_BEGIN",flush=True)
    thread=threading.Thread(target=server.serve_forever,daemon=True)
    thread.start()
    print("D1_PHASE_TLS_THREAD_START_PASS",flush=True)
    print("D1_PHASE_TLS_SERVER_PASS",flush=True)
    try:
        result=run_integrated_common_qa(entry_url=ORIGIN+"/",authority=authority,
            native_public_key=native_key.public_key(),transport=transport,
            fixtures=tuple((u,birth.PASSWORD) for u in users))
        assert result=="D1_COMMON_QA_TWO_OWNERS_NATIVE_PRF_PRE_POST_PASS"
    finally:
        server.shutdown();server.server_close();thread.join(timeout=5)
        clear_url_caches();sys.modules.pop(routes.__name__,None)
