"""Non-mounted Playwright harness for the common-origin synthetic gate.

Requires a separately prepared isolated test terminal with trusted TLS, real
native Django login, the exact public frontend modules and a genuinely born
fictive account. No browser session belonging to a person may be reused.
"""
from urllib.parse import urlsplit
from playwright.sync_api import sync_playwright
from core.d1_provision_authority import _qualification

ORIGIN = "https://iamina-web.example.invalid"

def run_isolated_common_possession(*, email, password, terminal):
    # The server fixture must establish exact trusted TLS and QA database.
    _qualification(ORIGIN)
    if terminal.origin != ORIGIN or not terminal.isolated:
        raise RuntimeError("common QA terminal unavailable")
    entry=urlsplit(terminal.entry_url)
    if (entry.scheme!="https" or entry.netloc!="iamina-web.example.invalid" or
            entry.query or entry.fragment or entry.username or entry.password):
        raise RuntimeError("wrong qualification terminal URL")
    def guard(route):
        u=urlsplit(route.request.url)
        if u.scheme=="https" and u.netloc=="iamina-web.example.invalid":
            route.continue_()
        else:
            route.abort()
    with sync_playwright() as pw:
        # Explicit sandbox and certificate verification; no bypass switches.
        browser=pw.chromium.launch(channel="chrome",headless=True,chromium_sandbox=True)
        if browser.version!="158.0.8127.88":
            browser.close()
            raise RuntimeError("qualification Chrome version mismatch")
        context=browser.new_context(ignore_https_errors=False)
        context.route("**/*",guard)
        page=context.new_page()
        cdp=context.new_cdp_session(page)
        authenticator=None
        try:
            cdp.send("WebAuthn.enable")
            authenticator=cdp.send("WebAuthn.addVirtualAuthenticator",{
                "options":{"protocol":"ctap2","ctap2Version":"ctap2_1",
                           "transport":"internal","hasResidentKey":True,
                           "hasUserVerification":True,"isUserVerified":True,
                           "automaticPresenceSimulation":True,"hasPrf":True}
            })["authenticatorId"]
            page.goto(terminal.entry_url,wait_until="load")
            if page.evaluate("location.origin") != ORIGIN:
                raise RuntimeError("wrong qualification origin")
            result=page.evaluate("""async credentials=>{
              const gate=await import('/d1_common_origin_browser_gate.mjs');
              return await gate.qualifyBrowserPossession(credentials);
            }""",{"email":email,"password":password})
            expected={"nativeProof":True,"virtualBrowserPrf":True,
                      "durableCounterAdvanced":True,"possessionRevoked":True,
                      "admissionAuthorized":False}
            if result != expected:
                raise RuntimeError("qualification refused")
            return "D1_COMMON_VIRTUAL_POSSESSION_ONLY_PASS"
        finally:
            if authenticator is not None:
                cdp.send("WebAuthn.removeVirtualAuthenticator",{"authenticatorId":authenticator})
            cdp.send("WebAuthn.disable")
            context.close()
            browser.close()

# Concrete trusted host bindings for the common QA entry. Exposed only to the
# exact disposable page, never mounted as HTTP endpoint or product authority.
import base64
import hashlib
import secrets
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from core.native_auth import verify_native_token
from core.d1_prf_authority_candidate import VerifiedContext, Refused, require
from core.tests.qualification.d1_common_origin_subject import verified_native_subject
from core.tests.qualification.d1_common_origin_fixture_authority import Fixture

def _qa_b64(raw):
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")

def _qa_raw(value, limit):
    require(type(value) is str and 0<len(value)<=4*limit//3+4)
    raw=base64.urlsafe_b64decode(value+"="*((-len(value))%4))
    require(0<len(raw)<=limit and _qa_b64(raw)==value)
    return raw

def _qa_public(key):
    return key.public_bytes(serialization.Encoding.DER,
                            serialization.PublicFormat.SubjectPublicKeyInfo)

class CommonQaHostBindings:
    def __init__(self, *, page, fixture_authority, native_public_key, transport):
        _qualification(ORIGIN)
        require(page.url.startswith(ORIGIN+"/") and transport.origin==ORIGIN)
        self.page,self.authority,self.native_key,self.transport=(
            page,fixture_authority,native_public_key,transport)
        self.current=None
        self.operation=None
        self.pre_signed=False
        page.expose_binding("iaminaQaAttachNative",self.attach)
        page.expose_binding("iaminaQaSignPreAdmission",self.sign_pre_admission)

    def _guard(self, source):
        _qualification(ORIGIN)
        require(source["page"]==self.page and source["frame"]==self.page.main_frame and
                urlsplit(self.page.url).scheme=="https" and
                urlsplit(self.page.url).netloc=="iamina-web.example.invalid")

    def attach(self, source, data):
        self._guard(source)
        require(self.current is None and type(data) is dict and
          set(data)=={"token","owner","epoch","generation","receipt","receiptSignature","sessionPublic"})
        token=data["token"]
        require(type(token) is str and token.startswith("iamina.") and len(token)<=4096)
        user=verify_native_token(token)
        require(user.pk==data["owner"] and user.pk in (900001,900002))
        subject=verified_native_subject(user,token)
        ctx=VerifiedContext(user.pk,subject.binding,data["epoch"],data["generation"],
                            secrets.token_hex(32))
        ctx.fields(ORIGIN)
        sig=_qa_raw(data["receiptSignature"],64)
        require(len(sig)==64 and type(data["receipt"]) is str and len(data["receipt"])<=4096)
        fixture=Fixture(user,token,ctx,data["receipt"],sig,self.native_key)
        self.authority.attach_verified_native(fixture)
        print("D1_PHASE_NATIVE_RECEIPT_PASS",flush=True)
        spki=_qa_raw(data["sessionPublic"],256)
        key=serialization.load_der_public_key(spki)
        require(isinstance(key,ec.EllipticCurvePublicKey) and
                isinstance(key.curve,ec.SECP256R1) and _qa_public(key)==spki)
        session=self.transport.add_verified_fixture(ctx,key)
        self.current=ctx
        self.session=session
        return {"sessionId":session,"nonce":ctx.nonce,
                "vaultPublicKey":_qa_b64(_qa_public(self.authority.public_key()))}

    def sign_pre_admission(self, source, data):
        self._guard(source)
        require(self.current is not None and not self.pre_signed and
                type(data) is dict and set(data)=={"operationId"})
        operation=data["operationId"]
        # The host runs actual PRF inspection and independent read-only store
        # observation; a page boolean or a native receipt alone cannot sign.
        print("D1_PHASE_PRECOMMIT_BEGIN",flush=True)
        evidence,signature=self.authority.qualify_pre_admission(
            ctx=self.current,operation=operation,page=self.page)
        self.operation=operation
        self.pre_signed=True
        print("D1_PHASE_PRECOMMIT_PASS",flush=True)
        return {"receipt":_qa_b64(evidence),"signature":_qa_b64(signature),
            "publicKey":_qa_b64(_qa_public(self.authority.terminal_public_key()))}

    def inspect_after_runtime(self):
        require(self.pre_signed and self.current is not None and self.operation is not None)
        print("D1_PHASE_POST_TERMINAL_BEGIN",flush=True)
        reopened,marker=self.authority.inspect_terminal(ctx=self.current,
            operation=self.operation,page=self.page)
        # Exact integrated runtime owner is terminal; another owner cannot
        # inspect that operation, and fresh issuance cannot be repeated.
        foreign=VerifiedContext(900002 if self.current.owner==900001 else 900001,
            self.current.binding,self.current.epoch,self.current.generation,self.current.nonce)
        try:
            self.authority.status(foreign,self.operation)
        except Refused:
            pass
        else:
            raise RuntimeError("D1 cross-owner status was not refused")
        try:
            self.authority.reserve(self.current)
        except Refused:
            pass
        else:
            raise RuntimeError("D1 terminal reissuance was not refused")
        self.transport.revoke(self.session)
        self.page=reopened
        print("D1_PHASE_POST_TERMINAL_PASS",flush=True)
        return marker,reopened

    def terminal_key_pin(self):
        return hashlib.sha256(_qa_public(self.authority.terminal_public_key())).hexdigest()

def run_integrated_common_qa(*, entry_url, authority, native_public_key,
                             transport, fixtures):
    """One Chromium context, distinct CDP targets; no credential export.
    Physical A/B/A already qualified elsewhere. This run verifies two
    independent fresh owners and durable HTTP/browser terminal evidence.
    """
    _qualification(ORIGIN)
    require(entry_url==ORIGIN+"/" and type(fixtures) is tuple and len(fixtures)==2)
    def guard(route):
        u=urlsplit(route.request.url)
        if u.scheme=="https" and u.netloc=="iamina-web.example.invalid":
            route.continue_()
        else:
            route.abort()
    observations=[]
    print("D1_PHASE_PLAYWRIGHT_START_BEGIN",flush=True)
    with sync_playwright() as pw:
        print("D1_PHASE_PLAYWRIGHT_START_PASS",flush=True)
        print("D1_PHASE_CHROMIUM_SANDBOX_LAUNCH_BEGIN",flush=True)
        browser=pw.chromium.launch(channel="chrome",headless=True,chromium_sandbox=True)
        if browser.version!="158.0.8127.88":
            browser.close()
            raise RuntimeError("qualification Chrome version mismatch")
        print("D1_PHASE_CHROMIUM_SANDBOX_LAUNCH_PASS",flush=True)
        print("D1_PHASE_CHROMIUM_CONTEXT_BEGIN",flush=True)
        context=browser.new_context(ignore_https_errors=False,service_workers="block")
        print("D1_PHASE_CHROMIUM_CONTEXT_PASS",flush=True)
        context.route("**/*",guard)
        try:
            for user,password in fixtures:
                print("D1_PHASE_CHROMIUM_PAGE_BEGIN",flush=True)
                page=context.new_page()
                print("D1_PHASE_CHROMIUM_PAGE_PASS",flush=True)
                print("D1_PHASE_CDP_SESSION_BEGIN",flush=True)
                cdp=context.new_cdp_session(page)
                print("D1_PHASE_CDP_SESSION_PASS",flush=True)
                authenticator=None
                try:
                    print("D1_PHASE_CDP_WEBAUTHN_ENABLE_BEGIN",flush=True)
                    cdp.send("WebAuthn.enable")
                    print("D1_PHASE_CDP_WEBAUTHN_ENABLE_PASS",flush=True)
                    print("D1_PHASE_CDP_PRF_AUTHENTICATOR_BEGIN",flush=True)
                    authenticator=cdp.send("WebAuthn.addVirtualAuthenticator",{
                      "options":{"protocol":"ctap2","ctap2Version":"ctap2_1",
                        "transport":"internal","hasResidentKey":True,
                        "hasUserVerification":True,"isUserVerified":True,
                        "automaticPresenceSimulation":True,"hasPrf":True}
                    })["authenticatorId"]
                    print("D1_PHASE_CDP_PRF_AUTHENTICATOR_PASS",flush=True)
                    print("D1_PHASE_BROWSER_BOOT_BEGIN",flush=True)
                    allowed={"D1_PHASE_NATIVE_LOGIN_BEGIN","D1_PHASE_NATIVE_LOGIN_PASS",
                      "D1_PHASE_NATIVE_ENROLL_BEGIN","D1_PHASE_NATIVE_ENROLL_PASS",
                      "D1_PHASE_NATIVE_RECEIPT_BEGIN","D1_PHASE_PRF_PROVISION_BEGIN",
                      "D1_PHASE_PRF_PROVISION_PASS","D1_PHASE_PRF_INSPECT_BEGIN",
                      "D1_PHASE_PRF_INSPECT_PASS","D1_PHASE_PORT_BEGIN","D1_PHASE_PORT_PASS",
                      "D1_PHASE_RUNTIME_BEGIN","D1_PHASE_RUNTIME_PASS"}
                    boot_stages=("LOADER","ENGINE","RUNAPP","DART_ENTRY","DART_BINDING","DART_GUARD","DART_EXPORT",
                                 "QA_DART_OWNER","QA_DART_CONSTRUCT","QA_DART_INPUT","QA_DART_AUTH_INIT")
                    allowed.update(f"D1_PHASE_{stage}_{state}" for stage in boot_stages
                                   for state in ("BEGIN","PASS"))
                    names=("Error","TypeError","ReferenceError","SyntaxError","SecurityError",
                           "NetworkError","AbortError","CompileError","LinkError","RuntimeError","OTHER")
                    allowed.update(f"D1_BOOT_CATEGORY_{stage}_{name}" for stage in ("LOADER","ENGINE","RUNAPP")
                                   for name in names)
                    page.on("console",lambda msg: print(msg.text,flush=True)
                            if msg.text in allowed else None)
                    page.on("pageerror",lambda error: print("D1_BOOT_CATEGORY_PAGE_ERROR",flush=True))
                    def observe_response(response):
                        u=urlsplit(response.url)
                        roles={"/flutter_bootstrap.js":"BOOTSTRAP","/main.dart.js":"MAIN"}
                        if u.scheme=="https" and u.netloc=="iamina-web.example.invalid" and u.path in roles:
                            print("D1_BOOT_CATEGORY_"+roles[u.path]+("_HTTP_200" if response.status==200
                                  else "_HTTP_OTHER"),flush=True)
                        if u.scheme=="https" and u.netloc=="iamina-web.example.invalid" and u.path.endswith(".mjs"):
                            media=response.headers.get("content-type","").split(";")[0].strip().lower()
                            print("D1_BOOT_CATEGORY_MODULE_HTTP_200" if response.status==200 and media in ("text/javascript","application/javascript") else "D1_BOOT_CATEGORY_MODULE_HTTP_OTHER",flush=True)
                    page.on("response",observe_response)
                    print("D1_PHASE_DOCUMENT_HTTPS_BEGIN",flush=True)
                    try:
                        response=page.goto(entry_url,wait_until="load")
                    except Exception as error:
                        print("D1_BOOT_CATEGORY_NAV_TIMEOUT" if "timeout" in type(error).__name__.lower()
                              else "D1_BOOT_CATEGORY_NAV_ERROR",flush=True)
                        raise
                    print("D1_BOOT_CATEGORY_DOC_HTTP_200" if response is not None and response.status==200
                          else "D1_BOOT_CATEGORY_DOC_HTTP_OTHER",flush=True)
                    print("D1_PHASE_DOCUMENT_HTTPS_PASS",flush=True)
                    print("D1_PHASE_DOCUMENT_ORIGIN_BEGIN",flush=True)
                    require(page.evaluate("location.origin")==ORIGIN)
                    print("D1_PHASE_DOCUMENT_ORIGIN_PASS",flush=True)
                    print("D1_PHASE_DART_FUNCTION_BEGIN",flush=True)
                    page.wait_for_function("typeof window.iaminaD1CommonQaRun==='function'",timeout=30000)
                    print("D1_PHASE_DART_FUNCTION_PASS",flush=True)
                    print("D1_PHASE_BROWSER_BOOT_PASS",flush=True)
                    print("D1_PHASE_QA_HOST_BIND_BEGIN",flush=True)
                    bindings=CommonQaHostBindings(page=page,fixture_authority=authority,
                        native_public_key=native_public_key,transport=transport)
                    print("D1_PHASE_QA_HOST_BIND_PASS",flush=True)
                    print("D1_PHASE_QA_ESM_IMPORT_BEGIN",flush=True)
                    page.evaluate("""async ()=>{
                        const gate=await import('/d1_common_origin_browser_gate.mjs');
                        if(Object.hasOwn(globalThis,'iaminaD1CommonQaProvision'))
                          throw Error('QA bootstrap already installed');
                        Object.defineProperty(globalThis,'iaminaD1CommonQaProvision',{
                          value:gate.installCommonQaProvision,writable:false,configurable:false});
                    }""")
                    print("D1_PHASE_QA_ESM_IMPORT_PASS",flush=True)
                    print("D1_PHASE_QA_DART_CALL_BEGIN",flush=True)
                    result=page.evaluate("""async input=>JSON.parse(await
                        window.iaminaD1CommonQaRun(input.email,input.password,input.owner,true))""",
                        {"email":user.email,"password":password,"owner":user.pk})
                    print("D1_PHASE_QA_DART_CALL_PASS",flush=True)
                    require(type(result) is dict and set(result)=={
                       "owner","epoch","generation","exactRead","durableRetired","admissionAuthorized"} and
                       result["owner"]==user.pk and result["exactRead"] is True and
                       result["durableRetired"] is True and result["admissionAuthorized"] is False and
                       bindings.current.epoch==result["epoch"] and
                       bindings.current.generation==result["generation"])
                    # The virtual authenticator is never copied or exported.
                    # Remove it before the host closes the target; the reopen
                    # below is ciphertext/fence observation, not a PRF read.
                    cdp.send("WebAuthn.removeVirtualAuthenticator",{"authenticatorId":authenticator})
                    authenticator=None
                    cdp.send("WebAuthn.disable")
                    marker,reopened=bindings.inspect_after_runtime()
                    require(marker=="D1_QA_DURABLE_ENCRYPTED_OBSERVATION_ONLY")
                    observations.append(user.pk)
                    reopened.close()
                finally:
                    if authenticator is not None:
                        cdp.send("WebAuthn.removeVirtualAuthenticator",{"authenticatorId":authenticator})
                    if not page.is_closed(): page.close()
            require(set(observations)=={900001,900002})
            return "D1_COMMON_QA_TWO_OWNERS_NATIVE_PRF_PRE_POST_PASS"
        finally:
            context.close();browser.close()
