"""Unregistered HTTP adapter for a disposable same-origin QA fixture.

Only an isolated test URLconf may mount these closures. No production URLconf,
network service, admission grant or actual account is provided by this module.
"""
import base64

from django.conf import settings
from django.db import connection
from django.urls import path

from core.api.v1.d1_session import _decode, _payload, _reply, _require
from core.d1_provision_authority import _qualification, QualificationAuthority
from core.d1_session_proof import _native_identity
from core.native_auth import verify_native_token

ORIGIN = "https://iamina-web.example.invalid"
HOST = "iamina-web.example.invalid"
PREFIX = "__d1_qa_native__/"

def _b64(value):
    return None if value is None else base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")

def build_native_patterns(authority):
    """Construct only in the explicitly enabled native PG16 test URLconf."""
    _qualification(ORIGIN)
    _require(type(authority) is QualificationAuthority and authority._origin == ORIGIN)
    _require(getattr(settings,"IAMINA_D1_COMMON_FIXTURE_HTTP",False) is True)

    def guard(request, route):
        _qualification(ORIGIN)
        _require(getattr(settings,"IAMINA_D1_COMMON_FIXTURE_HTTP",False) is True and
                 connection.get_autocommit() and not connection.in_atomic_block)
        _require(request.method=="POST" and request.is_secure() and
                 request.META.get("REMOTE_ADDR") in ("127.0.0.1","::1") and
                 request.get_host()==HOST and
                 request.headers.get("Origin")==ORIGIN and
                 request.headers.get("Sec-Fetch-Site")=="same-origin" and
                 request.path==request.path_info=="/"+PREFIX+route and
                 not request.META.get("QUERY_STRING"))
        _require(settings.SESSION_COOKIE_NAME not in request.COOKIES and
                 not getattr(getattr(request,"user",None),"is_authenticated",False))
        auth=request.headers.get("Authorization","")
        _require(type(auth) is str and auth.startswith("Bearer iamina.") and
                 auth.isascii() and auth==auth.strip() and len(auth)<=4103)
        token=auth[7:]
        identity=_native_identity(token)
        user=verify_native_token(token)
        _require(identity.user_id==user.pk and user.pk in (900001,900002))
        return token

    def refusal():
        return _reply({"error":{"code":"D1_NATIVE_QA_REFUSED","retryable":False}},403)

    def handler(action, start):
        route=action+("/begin" if start else "/finish")
        def view(request):
            try:
                token=guard(request,route)
                if start:
                    data=_payload(request,{"password"})
                    options=(authority.begin_reserve if action=="reserve"
                             else authority.begin_redeem)(token,data["password"])
                    return _reply({"ceremonyId":options.ceremony_id,
                        "createChallenge":_b64(options.create_challenge),
                        "proofChallenge":_b64(options.proof_challenge),
                        "userHandle":_b64(options.user_handle),
                        "credentialId":_b64(options.credential_id),
                        "admissionAuthorized":False})
                fields={"ceremonyId","assertion"}
                if action=="redeem":
                    fields.update(("ticket","signature"))
                data=_payload(request,fields,maximum=98304)
                assertion=_decode(data["assertion"],32768)
                if action=="reserve":
                    result=authority.reserve(token,data["ceremonyId"],assertion)
                    return _reply({"operationId":result["operationId"],
                        "ticket":result["ticket"],"signature":_b64(result["signature"]),
                        "admissionAuthorized":False})
                signature=_decode(data["signature"],64)
                _require(type(signature) is bytes and len(signature)==64)
                result=authority.redeem(token,data["ceremonyId"],assertion,
                    ticket=data["ticket"],signature=signature)
                _require(result["qualificationRedeemed"] is True and
                         result["admissionAuthorized"] is False)
                return _reply({"operationId":result["operationId"],
                    "qualificationRedeemed":True,"admissionAuthorized":False,
                    "receipt":result["receipt"],"receiptSignature":_b64(result["receiptSignature"])})
            except Exception:
                return refusal()
        return view

    return [
        path(PREFIX+action+("/begin" if start else "/finish"),handler(action,start))
        for action in ("reserve","redeem") for start in (True,False)
    ]
