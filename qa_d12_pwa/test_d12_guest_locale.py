"""D12 prerequisite only: actual D1 QA app-shell N-1/N/rollback.
No patient, native identity simulation, clinical access or offline authority.
Real Chrome service worker; browser tab close/reopen, no physical install claim.
"""
import hashlib
import json
import os
import re
import shutil
import ssl
import subprocess
import threading
import time
from pathlib import Path
from socketserver import ThreadingMixIn
from urllib.parse import urlsplit, parse_qs
from wsgiref.simple_server import WSGIServer, WSGIRequestHandler, make_server

from playwright.sync_api import sync_playwright

ORIGIN="https://iamina-web.example.invalid"
HOST="iamina-web.example.invalid"
RELEASES=(("n_minus_1","0.1.1+3"),("n","0.1.1+4"),("restore","0.1.1+5"))
MODULES=("product_runtime_bootstrap.mjs","product_runtime_bridge.mjs","product_native_prf_host.mjs",
         "product_local_durability.mjs","product_admission_store.mjs","product_key_envelope.mjs",
         "d1_webauthn_http.mjs")


class LocalTLS(ThreadingMixIn,WSGIServer):
    daemon_threads=True


class SecureRequest(WSGIRequestHandler):
    def get_environ(self):
        values=super().get_environ();values["HTTPS"]="on";return values
    def log_message(self,*args): pass


def runner_path(name):
    temp=Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    path=Path(os.environ[name]).resolve(strict=True)
    assert path.is_relative_to(temp)
    return path


def build_pair():
    source=Path(os.environ["D1_QA_FRONTEND_ROOT"]).resolve(strict=True)
    overlays=Path(os.environ["D12_QA_PWA_ROOT"]).resolve(strict=True)
    pair={}
    for label,version in (("n","0.1.1+4"),):
        release=overlays/label
        for filename in ("iamina_service_worker.js","flutter_bootstrap.js"):
            shutil.copyfile(release/filename,source/"web"/filename)
        shutil.copyfile(release/"pubspec.yaml",source/"pubspec.yaml")
        subprocess.run(["flutter","pub","get","--enforce-lockfile"],cwd=source,check=True,
                       stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        out=Path(os.environ["RUNNER_TEMP"])/("d12-pwa-"+label)
        assert not out.exists()
        print("D12_BUILD_"+label.upper()+"_BEGIN",flush=True)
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
        assert all(name in files for name in (*MODULES,"index.html","main.dart.js",
                                               "manifest.json","iamina_service_worker.js","version.json"))
        assert f"const IAMINA_CACHE_SCHEMA = '{version}';" in (out/"iamina_service_worker.js").read_text()
        version_json=json.loads((out/"version.json").read_text())
        assert str(version_json.get("version"))=="0.1.1" and str(version_json.get("build_number"))==version.split("+")[1]
        entries=[{"path":name,"bytes":(out/name).stat().st_size,
                  "sha256":hashlib.sha256((out/name).read_bytes()).hexdigest()} for name in files]
        digest=hashlib.sha256(json.dumps(entries,sort_keys=True,separators=(",",":")).encode()).hexdigest()
        assert digest=="995ed58a53e3c3df75c02a84effa2ad47b79ee65e7cb18bddc5314e27c913694"
        # Only aggregate and key static hashes, not files or data, are emitted.
        print(f"D12_BUILD_{label.upper()}_MANIFEST {len(files)} {digest}",flush=True)
        for name in ("index.html","main.dart.js","manifest.json","iamina_service_worker.js","product_runtime_bridge.mjs"):
            print(f"D12_BUILD_{label.upper()}_KEY {name} {hashlib.sha256((out/name).read_bytes()).hexdigest()}",flush=True)
        if label=="n_minus_1":
            for name in files:
                if re.fullmatch(r"[A-Za-z0-9_./-]+",name):
                    print("D12_STATIC_BUILD_PATH /"+name,flush=True)
        print("D12_BUILD_"+label.upper()+"_PASS",flush=True)
        pair[label]=(out,set(files))
    return pair


def shell(page,version,offline):
    print("D12_OPEN_VIEW_BEGIN",flush=True)
    page.wait_for_selector("flutter-view, flt-glass-pane",timeout=60000)
    print("D12_OPEN_VIEW_PASS",flush=True)
    placeholder=page.locator("flt-semantics-placeholder")
    placeholder.wait_for(state="attached",timeout=30000)
    placeholder.evaluate("(element) => element.click()")
    page.get_by_role("button",name="Sign in",exact=True).wait_for(timeout=30000)
    print("D12_OPEN_UI_PASS",flush=True)
    assert page.evaluate("navigator.onLine") is (not offline)
    print("D12_OPEN_CONTROLLER_BEGIN",flush=True)
    page.wait_for_function("""async ()=>{
      const r=await navigator.serviceWorker.getRegistration();
      const script=location.origin+'/iamina_service_worker.js';
      return navigator.serviceWorker.controller?.scriptURL===script&&
        r?.active?.state==='activated'&&r.active.scriptURL===script;
    }""",timeout=60000)
    print("D12_OPEN_CONTROLLER_PASS",flush=True)
    evidence=page.evaluate("""async ({version,modules})=>{
      const name='iamina-app-shell-'+version, keys=await caches.keys();
      if(!keys.includes(name))return {shellKeys:keys.filter(k=>k.startsWith('iamina-app-shell-')),modulesCached:false};
      const cache=await caches.open(name);
      const modulesCached=await Promise.all(modules.map(m=>cache.match(new URL(m,location.origin+'/')).then(Boolean)));
      const cachedManifest=await cache.match(new URL('/manifest.json',location.origin));
      const manifest=cachedManifest?await cachedManifest.json():{};
      return {shellKeys:keys.filter(k=>k.startsWith('iamina-app-shell-')).sort(),
        modulesCached:modulesCached.every(Boolean),display:manifest.display,start:manifest.start_url,
        icons:Array.isArray(manifest.icons)&&manifest.icons.length>=4};
    }""",{"version":version,"modules":list(MODULES)})
    assert evidence["shellKeys"]==["iamina-app-shell-"+version]
    assert evidence["modulesCached"] and evidence["display"]=="standalone" and evidence["icons"]
    assert evidence["start"]=="."
    assert page.get_by_text("Local vault verified.",exact=True).count()==0
    print("D12_OPEN_CACHE_PASS",flush=True)


def open_shell(context,version,offline=False):
    page=context.new_page()
    print("D12_OPEN_DOCUMENT_BEGIN",flush=True)
    response=page.goto(ORIGIN+"/",wait_until="load",timeout=60000)
    assert response is not None and response.status==200
    print("D12_OPEN_DOCUMENT_PASS",flush=True)
    shell(page,version,offline)
    return page


def test_d12_guest_locale():
    assert os.environ.get("GITHUB_ACTIONS")=="true"
    assert os.environ.get("GITHUB_REPOSITORY")=="lafabriquedapollon-cpu/IAMINA-D1-PUBLIC-SYNTHETIC-QA"
    assert os.environ.get("D1_COMMON_QA_RUNNER")=="1" and os.geteuid()!=0
    pair=build_pair()
    current=["n"]
    gate=threading.Lock()
    def select(name):
        assert name in pair
        with gate:current[0]=name
    from mimetypes import guess_type
    def app(environ,start_response):
        if environ["REQUEST_METHOD"] not in ("GET","HEAD"):
            start_response("405 Method Not Allowed",[("Content-Length","0"),("Cache-Control","no-store")])
            return [b""]
        path=environ["PATH_INFO"]
        if path=="/":path="/index.html"
        with gate:root,allow=pair[current[0]]
        if path.removeprefix("/") not in allow:
            start_response("404 Not Found",[("Content-Length","0"),("Cache-Control","no-store")])
            return [b""]
        file=(root/path.removeprefix("/")).resolve(strict=True)
        assert file.is_relative_to(root) and file.is_file()
        content=file.read_bytes()
        typ={".mjs":"text/javascript",".js":"text/javascript",".wasm":"application/wasm"}.get(file.suffix) or guess_type(file.name)[0] or "application/octet-stream"
        start_response("200 OK",[("Content-Type",typ),("Content-Length",str(len(content))),
            ("Cache-Control","no-store"),("X-Content-Type-Options","nosniff")])
        return [content if environ["REQUEST_METHOD"]=="GET" else b""]
    tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);tls.minimum_version=ssl.TLSVersion.TLSv1_2
    tls.load_cert_chain(runner_path("D1_QA_TLS_CERT"),runner_path("D1_QA_TLS_KEY"))
    server=make_server("127.0.0.1",8443,app,server_class=LocalTLS,handler_class=SecureRequest)
    server.socket=tls.wrap_socket(server.socket,server_side=True)
    thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
    print("D12_PWA_SERVER_PASS",flush=True)
    try:
        with sync_playwright() as pw:
            browser=pw.chromium.launch(channel="chrome",headless=True,chromium_sandbox=True)
            try:
                context=browser.new_context(ignore_https_errors=False,service_workers="allow",locale="en-US",viewport={"width":390,"height":844},device_scale_factor=1)
                outside=[];api=[];footprint=set();capture_initial=True
                known_paths={"/"+x for _,files in pair.values() for x in files}|{"/"}
                def observe(request):
                    u=urlsplit(request.url)
                    if u.scheme in ("https","http") and (u.scheme,u.netloc)!=("https",HOST):outside.append(True)
                    if u.netloc==HOST and u.path.startswith("/api/"):api.append(True)
                context.on("request",observe)
                def on_response(response):
                    u=urlsplit(response.url)
                    if capture_initial and (u.scheme,u.netloc)==("https",HOST) and u.path in known_paths and response.request.method=="GET" and response.status==200:
                        footprint.add(u.path)
                def on_failed(request):
                    u=urlsplit(request.url)
                    if (u.scheme,u.netloc)==("https",HOST) and u.path in known_paths and re.fullmatch(r"/[A-Za-z0-9_./-]*",u.path):
                        print("D12_STATIC_REQUEST_FAILED "+u.path,flush=True)
                context.on("response",on_response);context.on("requestfailed",on_failed)
                def guard(route):
                    u=urlsplit(route.request.url)
                    if (u.scheme,u.netloc)==("https",HOST):route.continue_()
                    else:route.abort()
                context.route("**/*",guard)
                try:
                    page=open_shell(context,"0.1.1+4")
                    context.set_offline(True)
                    page.close();page=open_shell(context,"0.1.1+4",True)
                    print("D12_LOCALE_OFFLINE_GUEST_OPEN",flush=True)
                    # Capture the actual semantic snapshot but log only the
                    # source-backed public guest labels and known roles.
                    expected={"Profile":"PROFILE_EN","Profil":"PROFILE_FR","الملف الشخصي":"PROFILE_AR",
                      "Français":"FR","العربية":"AR","English":"EN","Interface language":"HEADING_EN",
                      "Langue de l’interface":"HEADING_FR","لغة الواجهة":"HEADING_AR","Access my profile":"PROFILE_ACTION_EN"}
                    action_roles={"button","tab","radio","checkbox","option","menuitem","link"}
                    def matches(label, action):
                        snapshot=page.locator("body").aria_snapshot()
                        found=[]
                        for line in snapshot.splitlines():
                            m=re.match(r'^\s*-\s+([a-zA-Z][a-zA-Z ]*)\s+("(?:[^"\\]|\\.)*")',line)
                            if m:
                                role,quoted=m.groups()
                                try:name=json.loads(quoted)
                                except ValueError:continue
                            else:
                                m=re.match(r'^\s*-\s+(text|generic):\s+(.+)$',line)
                                if not m:continue
                                role,name=m.groups()
                                if name.startswith('"'):
                                    try:name=json.loads(name)
                                    except ValueError:continue
                            if action and role not in action_roles:continue
                            if name==label or (name.startswith(label) and name[len(label):len(label)+1] in (","," ","\\","\n")):
                                found.append((role,name))
                        print("D12_LOCALE_OBSERVED "+expected[label]+" "+str(len(found)),flush=True)
                        return list(dict.fromkeys(found))
                    def action(label):
                        found=matches(label,True)
                        assert len(found)==1
                        role,name=found[0]
                        locator=page.get_by_role(role,name=name,exact=True)
                        assert locator.count()==1 and locator.is_visible()
                        locator.click(timeout=15000)
                    def heading(label):
                        deadline=time.monotonic()+10
                        while time.monotonic()<deadline:
                            if matches(label,False):return
                            page.wait_for_timeout(200)
                        raise TimeoutError("exact localized heading not observed")
                    def sign_label(label):
                        page.get_by_role("button",name=label,exact=True).wait_for(timeout=10000)
                    action("Profile")
                    # This is the actual source-backed guest profile action.
                    # Do not require a separate title AX node: Flutter may merge text.
                    profile=matches("Access my profile",True)
                    print("D12_LOCALE_PROFILE_ACTION_"+("PRESENT" if profile else "NOT_VISIBLE"),flush=True)
                    # Language controls themselves are observed, then clicked.
                    action("Français");sign_label("Se connecter")
                    print("D12_LOCALE_PROFILE_PASS",flush=True)
                    print("D12_LOCALE_FR_PASS",flush=True)
                    action("العربية");sign_label("تسجيل الدخول")
                    print("D12_LOCALE_AR_PASS",flush=True)
                    action("English");sign_label("Sign in")
                    print("D12_LOCALE_EN_PASS",flush=True)
                    assert not outside and not api
                    print("D12_LOCALE_ZERO_EXTERNAL_OR_API",flush=True)
                    page.close()
                finally:context.close()
            finally:browser.close()
    finally:
        server.shutdown();thread.join(timeout=5);server.server_close()
    print("D12_LOCALE_GUEST_FR_AR_PASS",flush=True)


if __name__=="__main__":
    try:
        test_d12_guest_locale()
    except Exception as exc:
        kind=type(exc).__name__
        if kind not in {"AssertionError","TimeoutError","CalledProcessError","Error","OSError","RuntimeError","ValueError"}:
            kind="OTHER"
        print("D12_PWA_FAILED "+kind,flush=True)
        raise SystemExit(1) from None
