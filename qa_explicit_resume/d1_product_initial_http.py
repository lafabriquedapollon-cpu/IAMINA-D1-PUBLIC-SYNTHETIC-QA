"""Opt-in nonclinical product initial setup; distinct from proof-only routes."""
from django.conf import settings
from django.core.exceptions import RequestDataTooBig, SuspiciousOperation
from django.db import DatabaseError, connection
from django.http import UnreadablePostError
from core.api.v1.d1_session import _decode, _origin, _payload, _reply, _require
from core.api.v1.d1_webauthn import _b64, MAX_FINISH, MAX_CREDENTIAL
from core.auth_abuse import AuthRateLimitExceeded, enforce_d1_probe_account, enforce_d1_probe_ip
from core.d1_product_initial_authorization import (begin_initial, consume_initial,
                                                    begin_existing, verify_existing,
                                                    can_resume_initial_setup, resume_initial_setup)
from core.d1_product_setup_journal import product_setup_request, ProductSetupRequestStatus
from core.d1_session_proof import SessionProofRefused, _native_identity
from core.d1_webauthn_identity import _product_initial_enabled
from core.d1_webauthn_verifier import WebAuthnRefused
from core.native_auth import NativeTokenError, verify_native_token


def _refused(status=403):
    return _reply({"error": {"code": "D1_PRODUCT_INITIAL_REFUSED", "retryable": False}}, status)


def _handle(request, *, action):
    if (getattr(settings, "IAMINA_D1_HTTP_MODE", None) != "admission"
            or getattr(settings, "IAMINA_D1_WEBAUTHN_HTTP_ENABLED", False) is not True
            or not _product_initial_enabled()):
        return _refused(404)
    if request.method != "POST":
        return _refused(405)
    try:
        _require(connection.vendor == "postgresql" and connection.get_autocommit()
                 and not connection.in_atomic_block)
        origin = _origin(request)
        _require(request.path == request.path_info and not request.META.get("QUERY_STRING"))
        enforce_d1_probe_ip(request)
        auth = request.headers.get("Authorization", "")
        _require(type(auth) is str and auth.startswith("Bearer iamina.")
                 and len(auth) <= 4103 and auth.isascii() and auth == auth.strip())
        token = auth[7:]
        _native_identity(token)
        user = verify_native_token(token)
        _require(settings.SESSION_COOKIE_NAME not in request.COOKIES
                 and not getattr(getattr(request, "user", None), "is_authenticated", False))
        enforce_d1_probe_account(user.pk)
        if action == "prepare":
            _payload(request, set())
            status = product_setup_request(native_token=token, origin=origin, action="begin")
            if (status is ProductSetupRequestStatus.RECOVERY_REQUIRED
                    and can_resume_initial_setup(token, origin=origin)):
                # Guidance only. The old journal is not modified here.
                return _reply({"setupPending": False, "initialConsumed": False,
                               "admissionAuthorized": False, "resumeRequired": True})
            _require(status is ProductSetupRequestStatus.PENDING_VERIFICATION)
            return _reply({"setupPending": True, "initialConsumed": False,
                           "admissionAuthorized": False})
        if action == "resume":
            _require(getattr(settings, "IAMINA_D1_PRODUCT_INITIAL_RESUME_ENABLED", False) is True)
            data = _payload(request, {"password"})
            _require(resume_initial_setup(token, data["password"], origin=origin) is True)
            return _reply({"setupPending": True, "initialConsumed": False,
                           "admissionAuthorized": False})
        if action in ("begin", "begin_existing"):
            data = _payload(request, {"password"})
            start_native = begin_initial if action == "begin" else begin_existing
            options = start_native(token, data["password"], origin=origin)
            return _reply({"ceremonyId": options.ceremony_id,
                           "proofChallenge": _b64(options.proof_challenge),
                           "credentialId": _b64(options.credential_id),
                           "userHandle": _b64(options.user_handle),
                           "initialConsumed": False,
                           "admissionAuthorized": False})
        _require(action in ("consume", "verify_existing"))
        data = _payload(request, {"ceremonyId", "assertion"}, maximum=MAX_FINISH)
        assertion = _decode(data["assertion"], MAX_CREDENTIAL)
        if action == "verify_existing":
            result = verify_existing(token, data["ceremonyId"], assertion, origin=origin)
            _require(result.state == "existing_verified" and result.owner == user.pk)
            return _reply({"existingVerified": True, "scope": "existing-local-verification",
                           "owner": result.owner, "profile": result.profile,
                           "generation": result.generation, "origin": result.origin,
                           "ceremonyId": result.ceremony_id,
                           "credentialFingerprint": result.credential_fingerprint,
                           "admissionAuthorized": False})
        result = consume_initial(token, data["ceremonyId"], assertion, origin=origin)
        _require(result.state == "initial_consumed" and result.owner == user.pk)
        # The sole authorization is initial local setup, not a runtime or patient lease.
        return _reply({"initialConsumed": True, "scope": "initial-local-setup",
                       "owner": result.owner, "profile": result.profile,
                       "generation": result.generation, "origin": result.origin,
                       "ceremonyId": result.ceremony_id,
                       "credentialFingerprint": result.credential_fingerprint,
                       "admissionAuthorized": False})
    except AuthRateLimitExceeded as exc:
        response = _refused(429)
        response["Retry-After"] = str(exc.retry_after)
        return response
    except (SessionProofRefused, WebAuthnRefused, NativeTokenError, RequestDataTooBig,
            UnreadablePostError, SuspiciousOperation, DatabaseError, ValueError,
            TypeError, OverflowError, RecursionError):
        return _refused()


def prepare(request):
    return _handle(request, action="prepare")


def resume(request):
    return _handle(request, action="resume")


def begin(request):
    return _handle(request, action="begin")


def consume(request):
    return _handle(request, action="consume")


def existing_begin(request):
    return _handle(request, action="begin_existing")


def existing_verify(request):
    return _handle(request, action="verify_existing")
