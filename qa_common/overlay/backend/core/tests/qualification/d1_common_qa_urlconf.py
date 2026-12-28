"""Construct a disposable exact-origin QA URLconf; never register in amina.urls.

The runner supplies only the compiled QA build and the already constructed
native/vault qualification authorities. No clinical API is mounted.
"""
from pathlib import Path
from django.conf import settings
from django.http import Http404
from django.urls import path, re_path
from django.views.static import serve
from ninja import NinjaAPI, Router

from core.api.v1 import auth, d1_webauthn
from core.d1_provision_authority import _qualification
from core.tests.qualification.d1_common_native_http import build_native_patterns
from core.d1_prf_transport_candidate import CandidateTransport

ORIGIN="https://iamina-web.example.invalid"
HOST="iamina-web.example.invalid"

def build_qa_urlpatterns(*, native_authority, vault_transport, build_root, build_files, fixture_emails):
    _qualification(ORIGIN)
    if getattr(settings,"IAMINA_D1_COMMON_FIXTURE_HTTP",False) is not True:
        raise RuntimeError("D1 QA not enabled")
    if (type(vault_transport) is not CandidateTransport or vault_transport.origin!=ORIGIN or
            type(fixture_emails) is not tuple or len(fixture_emails)!=2 or
            len(set(fixture_emails))!=2 or
            any(not x.endswith("@example.invalid") for x in fixture_emails)):
        raise RuntimeError("D1 QA scope refused")
    root=Path(build_root).resolve(strict=True)
    files=frozenset(build_files)
    if "index.html" not in files or any(
            (not isinstance(x,str) or not x or x.startswith("/") or "\\" in x or
             ".." in x.split("/") or not (root/x).is_file()) for x in files):
        raise RuntimeError("D1 QA build manifest refused")

    def local(request):
        _qualification(ORIGIN)
        return (getattr(settings,"IAMINA_D1_COMMON_FIXTURE_HTTP",False) is True and
          request.is_secure() and request.get_host()==HOST and
          request.META.get("REMOTE_ADDR") in ("127.0.0.1","::1") and
          not request.META.get("QUERY_STRING"))

    def guarded(view):
        def wrapped(request,*args,**kwargs):
            if not local(request):
                raise Http404()
            return view(request,*args,**kwargs)
        return wrapped

    # Actual native API handlers; deliberately no patient/clinical URLs,
    # registration, Firebase, password changes, administration or OpenAPI.
    r=Router()
    @r.post("/auth/login",response=auth.AuthResponse)
    def login(request,data:auth.NativeLoginRequest):
        if not local(request) or data.email not in fixture_emails:
            raise Http404()
        return auth.login_native(request,data)
    @r.get("/auth/me",response=auth.UserResponse)
    def identity(request):
        if not local(request):
            raise Http404()
        return auth.current_identity(request)
    @r.post("/auth/logout")
    def logout(request):
        if not local(request):
            raise Http404()
        return auth.logout_native(request)
    api=NinjaAPI(urls_namespace="d1-common-qa-only",docs_url=None,openapi_url=None)
    api.add_router("",r)

    def static(request, asset="index.html"):
        if not local(request) or request.method!="GET" or asset not in files:
            raise Http404()
        resolved=(root/asset).resolve(strict=True)
        if not resolved.is_relative_to(root):
            raise Http404()
        response=serve(request, asset, document_root=root)
        response["Cache-Control"]="no-store"
        response["X-Content-Type-Options"]="nosniff"
        response["Referrer-Policy"]="no-referrer"
        return response

    return [
        path("api/v1/d1/webauthn/enroll/begin",guarded(d1_webauthn.enroll_begin)),
        path("api/v1/d1/webauthn/enroll/finish",guarded(d1_webauthn.enroll_finish)),
        path("api/v1/d1/webauthn/assert/begin",guarded(d1_webauthn.assert_begin)),
        path("api/v1/d1/webauthn/assert/finish",guarded(d1_webauthn.assert_finish)),
        *build_native_patterns(native_authority),
        path("d1-provision-candidate",guarded(vault_transport)),
        path("api/v1/",api.urls),
        path("",static),
        re_path(r"^(?P<asset>.+)$",static),
    ]
