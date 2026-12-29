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
    for label,version in RELEASES:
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
    a=pair["n_minus_1"][0]; b=pair["n"][0]
    # All authority/runtime source and web module bytes are identical.
    for name in (*MODULES,"index.html","manifest.json"):
        assert (a/name).read_bytes()==(b/name).read_bytes()
    print("D12_PAIR_PRODUCT_ASSETS_IDENTICAL",flush=True)
    restored,restored_paths=pair["restore"]
    baseline_paths=pair["n_minus_1"][1]
    assert baseline_paths==restored_paths==pair["n"][1]
    metadata={".last_build_id","flutter_bootstrap.js","iamina_service_worker.js","version.json"}
    payload=sorted(baseline_paths-metadata)
    entries=[]
    for name in payload:
        original=(a/name).read_bytes();new=(restored/name).read_bytes()
        assert original==new==(b/name).read_bytes()
        entries.append({"path":name,"bytes":len(original),"sha256":hashlib.sha256(original).hexdigest()})
    old=(a/"iamina_service_worker.js").read_bytes()
    assert old.count(b"0.1.1+3")==1
    assert (b/"iamina_service_worker.js").read_bytes()==old.replace(b"0.1.1+3",b"0.1.1+4")
    assert (restored/"iamina_service_worker.js").read_bytes()==old.replace(b"0.1.1+3",b"0.1.1+5")
    bootstrap=(a/"flutter_bootstrap.js").read_bytes()
    assert bootstrap==(b/"flutter_bootstrap.js").read_bytes()==(restored/"flutter_bootstrap.js").read_bytes()
    assert b".register('iamina_service_worker.js'" in bootstrap and b"release_probe=" not in bootstrap
    print("D12_STABLE_BOOTSTRAP_IDENTICAL",flush=True)
    base_version=json.loads((a/"version.json").read_text())
    restore_version=json.loads((restored/"version.json").read_text())
    assert str(base_version["build_number"])=="3" and str(restore_version["build_number"])=="5"
    assert {k:v for k,v in base_version.items() if k!="build_number"}=={k:v for k,v in restore_version.items() if k!="build_number"}
    digest=hashlib.sha256(json.dumps(entries,sort_keys=True,separators=(",",":")).encode()).hexdigest()
    assert len(payload)==64 and digest=="49966c0c66b1eed289b9c9ab06b2848613979cfba0921ae6ed351581a51a5bc0"
    print(f"D12_RESTORE_BASELINE_PAYLOAD_EXACT {len(payload)} {digest}",flush=True)
    print("D12_RESTORE_FRESH_ENVELOPE_ONLY",flush=True)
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


def worker_state(worker):
    return worker.evaluate("""async ()=>{
      const active=self.registration.active,waiting=self.registration.waiting;
      const stable=self.location.origin+'/iamina_service_worker.js';
      return {activeStable:active?.scriptURL===stable,
        waitingStable:waiting?.scriptURL===stable,
        activated:active?.state==='activated',
        waitingInstalled:waiting?.state==='installed',
        ownRelease:typeof IAMINA_CACHE_SCHEMA==='string'?IAMINA_CACHE_SCHEMA:null,
        ownCache:typeof CACHE_NAME==='string'?CACHE_NAME:null,
        shellKeys:(await caches.keys()).filter(x=>x.startsWith('iamina-app-shell-')).sort(),
        clients:(await self.clients.matchAll({type:'window',includeUncontrolled:true})).length};
    }""")


def stable_workers(context):
    return [w for w in context.service_workers if w.url==ORIGIN+"/iamina_service_worker.js"]


def wait_waiting(page,version,previous):
    page.wait_for_function("""async ()=>{
      const r=await navigator.serviceWorker.getRegistration();
      const script=location.origin+'/iamina_service_worker.js';
      return r?.waiting?.state==='installed'&&r.waiting.scriptURL===script&&
        r.active?.state==='activated'&&r.active.scriptURL===script&&
        navigator.serviceWorker.controller?.scriptURL===script;
    }""",timeout=90000)
    deadline=time.monotonic()+30
    while time.monotonic()<deadline:
        states=[]
        for worker in stable_workers(page.context):
            try: states.append(worker_state(worker))
            except Exception: continue
        wanted=sorted(["iamina-app-shell-"+version,"iamina-app-shell-"+previous])
        if (any(x["ownRelease"]==previous and x["activated"] and x["activeStable"] and x["waitingInstalled"]
                and x["waitingStable"] and x["shellKeys"]==wanted for x in states)
            and any(x["ownRelease"]==version and x["ownCache"]=="iamina-app-shell-"+version
                and x["waitingInstalled"] and x["waitingStable"] and x["shellKeys"]==wanted for x in states)):
            print("D12_STABLE_WAITING_CODE_"+{"0.1.1+4":"SUCCESSOR","0.1.1+5":"RESTORE"}[version],flush=True)
            return
        time.sleep(.25)
    raise TimeoutError("stable waiting code/generation not observed")


def wait_uncontrolled_activation(context,version):
    # Natural lifecycle; no takeover, skipWaiting, unregister, forced update or storage clearing.
    assert not context.pages
    deadline=time.monotonic()+30
    seen=set()
    while time.monotonic()<deadline:
        for worker in stable_workers(context):
            try: state=worker_state(worker)
            except Exception: continue
            label={"0.1.1+3":"BASELINE","0.1.1+4":"SUCCESSOR","0.1.1+5":"RESTORE"}.get(state["ownRelease"],"OTHER")
            cache_exact=state["shellKeys"]==["iamina-app-shell-"+version]
            observed=(label,int(bool(state["activeStable"])),int(bool(state["activated"])),int(bool(state["waitingInstalled"])),state["clients"],int(cache_exact))
            if observed not in seen:
                seen.add(observed)
                print("D12_STABLE_SW_STATE "+" ".join(map(str,observed)),flush=True)
            if (state["ownRelease"]==version and state["ownCache"]=="iamina-app-shell-"+version
                and state["activeStable"] and state["activated"] and not state["waitingInstalled"]
                and state["clients"]==0 and cache_exact):
                print("D12_STABLE_ACTIVE_CODE_"+label,flush=True)
                if version=="0.1.1+5":
                    print("D12_RESTORE_ACTIVE_CODE_AND_CACHE_ZERO_CLIENTS",flush=True)
                return
        time.sleep(.25)
    raise TimeoutError("stable natural activation with zero guest tabs not observed")


def test_d12_actual_pwa_shell_pair():
    assert os.environ.get("GITHUB_ACTIONS")=="true"
    assert os.environ.get("GITHUB_REPOSITORY")=="lafabriquedapollon-cpu/IAMINA-D1-PUBLIC-SYNTHETIC-QA"
    assert os.environ.get("D1_COMMON_QA_RUNNER")=="1" and os.geteuid()!=0
    pair=build_pair()
    current=["n_minus_1"]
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
                context=browser.new_context(ignore_https_errors=False,service_workers="allow",locale="en-US")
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
                    page=open_shell(context,"0.1.1+3")
                    print("D12_PWA_BASELINE_SHELL_ACTIVE",flush=True)
                    capture_initial=False
                    missing=page.evaluate("""async paths=>{
                      const name='iamina-app-shell-0.1.1+3';
                      if(!(await caches.keys()).includes(name))return paths;
                      const cache=await caches.open(name),out=[];
                      for(const path of paths)if(!await cache.match(new URL(path,location.origin)))out.push(path);
                      return out;
                    }""",sorted(footprint))
                    for path in missing:
                        if path in known_paths and re.fullmatch(r"/[A-Za-z0-9_./-]*",path):
                            print("D12_STARTUP_CACHE_MISSING "+path,flush=True)
                    context.set_offline(True)
                    page.close();page=open_shell(context,"0.1.1+3",True)
                    print("D12_PWA_BASELINE_OFFLINE_TAB_REOPEN",flush=True)
                    # Locale remains independently unqualified. Observe only
                    # known guest labels and continue the separate shell pair.
                    for label,tag in (("Profile","EN"),("Profil","FR"),("الملف الشخصي","AR")):
                        for role,rtag in (("button","BUTTON"),("tab","TAB"),("link","LINK"),("radio","RADIO")):
                            count=page.get_by_role(role,name=label,exact=True).count()
                            print(f"D12_GUEST_NAV_COUNT {tag}_{rtag} {count}",flush=True)
                        count=page.locator('[aria-label="'+label+'"]').count()
                        print(f"D12_GUEST_NAV_COUNT {tag}_ARIA {count}",flush=True)
                        count=page.get_by_text(label,exact=True).count()
                        print(f"D12_GUEST_NAV_COUNT {tag}_TEXT {count}",flush=True)
                    print("D12_PWA_GUEST_FR_AR_OFFLINE_NOT_QUALIFIED",flush=True)
                    context.set_offline(False);select("n")
                    response=page.reload(wait_until="load",timeout=60000)
                    assert response and response.status==200
                    wait_waiting(page,"0.1.1+4","0.1.1+3")
                    print("D12_PWA_SUCCESSOR_WAITING",flush=True)
                    page.close()
                    wait_uncontrolled_activation(context,"0.1.1+4")
                    print("D12_PWA_SUCCESSOR_NATURAL_ACTIVATION_ZERO_CLIENTS",flush=True)
                    page=open_shell(context,"0.1.1+4")
                    print("D12_PWA_SUCCESSOR_ACTIVE",flush=True)
                    context.set_offline(True)
                    page.close();page=open_shell(context,"0.1.1+4",True)
                    print("D12_PWA_SUCCESSOR_OFFLINE_TAB_REOPEN",flush=True)
                    context.set_offline(False);select("restore")
                    response=page.reload(wait_until="load",timeout=60000)
                    assert response and response.status==200
                    wait_waiting(page,"0.1.1+5","0.1.1+4")
                    print("D12_PWA_RESTORE_WAITING",flush=True)
                    page.close()
                    wait_uncontrolled_activation(context,"0.1.1+5")
                    print("D12_PWA_RESTORE_NATURAL_ACTIVATION_ZERO_CLIENTS",flush=True)
                    page=open_shell(context,"0.1.1+5")
                    print("D12_PWA_RESTORE_ACTIVE",flush=True)
                    context.set_offline(True)
                    page.close();page=open_shell(context,"0.1.1+5",True)
                    print("D12_PWA_RESTORE_OFFLINE_TAB_REOPEN",flush=True)
                    # Network is still disabled. Fetch a known, exact
                    # precached shell file with a new query and no-store to
                    # establish the actual controller served +5 bytes.
                    served=page.evaluate("""async ()=>{
                      if(navigator.onLine||!navigator.serviceWorker.controller)return null;
                      const response=await fetch('/main.dart.js?d12_proof=restore', {cache:'no-store'});
                      const hash=await crypto.subtle.digest('SHA-256',await response.arrayBuffer());
                      return {status:response.status,sha:Array.from(new Uint8Array(hash),x=>x.toString(16).padStart(2,'0')).join(''),
                        urlStable:navigator.serviceWorker.controller.scriptURL===location.origin+'/iamina_service_worker.js'};
                    }""")
                    expected=hashlib.sha256((pair["restore"][0]/"main.dart.js").read_bytes()).hexdigest()
                    assert served is not None and served["status"]==200 and served["sha"]==expected and served["urlStable"]
                    print("D12_RESTORE_CONTROLLED_OFFLINE_BYTES_EXACT "+expected,flush=True)
                    print("D12_RESTORE_CONTROLLED_STABLE_URL",flush=True)
                    assert not outside and not api
                    print("D12_PWA_ZERO_EXTERNAL_OR_API_REQUESTS",flush=True)
                    page.close()
                finally:context.close()
            finally:browser.close()
    finally:
        server.shutdown();thread.join(timeout=5);server.server_close()
    print("D12_PWA_SHELL_VERSIONED_RESTORATION_PASS",flush=True)
    print("D12_PWA_PHYSICAL_INSTALL_AND_PROTECTED_OFFLINE_NOT_QUALIFIED",flush=True)


if __name__=="__main__":
    try:
        test_d12_actual_pwa_shell_pair()
    except Exception as exc:
        kind=type(exc).__name__
        if kind not in {"AssertionError","TimeoutError","CalledProcessError","Error","OSError","RuntimeError","ValueError"}:
            kind="OTHER"
        print("D12_PWA_FAILED "+kind,flush=True)
        raise SystemExit(1) from None
