"""Public source-only, synthetic factory QA. Output enumerated status only."""
import asyncio, json, pathlib, sys, tempfile, threading, secrets, hashlib, platform
from collections import Counter
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit
from playwright.async_api import async_playwright
from importlib.metadata import version
CHECKS={
"factory_fresh_v12_a_b","factory_wrong_key_refused","factory_correct_key_after_refusal",
"no_active_vault_without_authenticated_owner","authenticated_a_without_key_refuses_vault",
"authenticated_a_opens_only_a_vault","logout_a_retires_vault_before_async_completion",
"identity_change_a_to_b_isolates_writes_and_reads","b_logout_then_a_restore_preserves_owner_data",
"all_identity_api_calls_fully_mocked_and_expected","all_worker_connections_closed_at_logout"}
STAGES={"BOOT","SEED_A","SEED_B","WRONG_KEY","AUTH_LIFECYCLE","DONE"}
REQUIRED={"index.html","flutter_bootstrap.js","main.dart.js","d1_encrypted_vault_worker.dart.js","sqlite3mc.wasm"}
JS_MARKERS=["loader-start","entrypoint","engine-start","engine-ready","runapp-start","runapp-resolved"]
DART_MARKERS={"wrapper-entry":"WRAPPER_ENTRY","product-frame":"PRODUCT_FRAME","dart-entry":"DART_ENTRY","qa-guard":"QA_GUARD_OK","js-witness":"JS_WITNESS_OK"}
CODES={"Error","TypeError","ReferenceError","SyntaxError","SecurityError","NetworkError","AbortError","CompileError","LinkError","RuntimeError","OTHER"}
class Handler(SimpleHTTPRequestHandler):
    def log_message(self,*_): pass
def error_code(err):
    msg=str(err)
    return next((x for x in sorted(CODES-{"OTHER","Error"},key=len,reverse=True) if x in msg),"OTHER")
async def main():
    assert version("playwright")=="1.55.0"
    assert platform.system()=="Darwin" and platform.machine()=="arm64"
    root=pathlib.Path(sys.argv[1]).resolve(strict=True)
    build=root/"flutter-build"
    assert all((build/n).is_file() and not (build/n).is_symlink() for n in REQUIRED)
    assert not any(x.is_symlink() for x in root.rglob("*"))
    assert hashlib.sha256((build/"sqlite3mc.wasm").read_bytes()).hexdigest()=="5a1cfe40252d05bbd174e66351d3c282f69784c6fd0c2d099bf7135c6e91b4ec"
    assert '<base href="/flutter-build/">' in (build/"index.html").read_text()
    server=ThreadingHTTPServer(("127.0.0.1",0),partial(Handler,directory=str(root)))
    threading.Thread(target=server.serve_forever,daemon=True).start()
    port=server.server_port
    origin=f"http://127.0.0.1:{port}"
    def local(url):
        u=urlsplit(url)
        return u.scheme=="http" and u.hostname=="127.0.0.1" and u.port==port
    blocked, errors, statuses=Counter(),Counter(),Counter()
    workers=[]
    def family(url):
        p=urlsplit(url).path
        n=pathlib.PurePosixPath(p).name
        if n in REQUIRED: return n
        if "/canvaskit/" in p: return "CANVASKIT"
        if "/assets/" in p: return "ASSET"
        if n.endswith((".woff",".woff2",".ttf",".otf")): return "FONT"
        return "OTHER_STATIC"
    async def request(route):
        if local(route.request.url) and route.request.method in {"GET","HEAD"}:
            return await route.continue_()
        blocked[family(route.request.url)]+=1
        await route.abort("blockedbyclient")
    async def websocket(ws):
        blocked["WEBSOCKET"]+=1
        await ws.close()
    try:
        async with async_playwright() as pw:
            with tempfile.TemporaryDirectory(prefix="d1-fixture-") as profile:
                ctx=await pw.webkit.launch_persistent_context(profile,headless=True,service_workers="block")
                try:
                    assert ctx.browser.version=="26.0"
                    await ctx.route("**/*",request)
                    await ctx.route_web_socket("**/*",websocket)
                    await ctx.add_init_script(script="window.__d1SyntheticRecoveryA="+json.dumps(secrets.token_urlsafe(32))+";window.__d1SyntheticRecoveryB="+json.dumps(secrets.token_urlsafe(32))+";")
                    page=ctx.pages[0] if ctx.pages else await ctx.new_page()
                    page.on("pageerror",lambda e:errors.update([error_code(e)]))
                    page.on("response",lambda r:statuses.update([family(r.url)+":"+str(r.status)]))
                    page.on("worker",lambda w:workers.append(local(w.url) and urlsplit(w.url).path=="/flutter-build/d1_encrypted_vault_worker.dart.js"))
                    async def safe_state():
                        mark=page.locator("html")
                        stage=await mark.get_attribute("data-d1-qa-stage")
                        diag=await mark.get_attribute("data-d1-engine-failure")
                        valid=diag and ":" in diag and diag.split(":",1)[0] in {"ENGINE","RUNAPP","LOADER"} and diag.split(":",1)[1] in CODES
                        renderer=await mark.get_attribute("data-d1-renderer")
                        return {"renderer":renderer if renderer in {"CPU","DEFAULT"} else "UNKNOWN","stage":stage if stage in STAGES else "NO_DART_MARKER","js":{k:(await mark.get_attribute("data-d1-"+k)=="1") for k in JS_MARKERS},"dart":{k:(await mark.get_attribute("data-d1-"+k)==v) for k,v in DART_MARKERS.items()},"failure":diag if valid else ("OTHER" if diag else None),"blocked":dict(blocked),"errors":dict(errors),"resources":dict(statuses),"workers":len(workers)}
                    try:
                        res=await page.goto(origin+"/flutter-build/index.html?phase=factoryOnly&run="+secrets.token_hex(16),wait_until="load",timeout=30000)
                        assert res and res.status==200
                        await page.wait_for_function("document.documentElement.getAttribute('data-d1-qa-stage') !== null",timeout=30000)
                        b=await safe_state()
                        assert b["renderer"]=="CPU"
                        assert all(b["dart"].values())
                        assert all(b["js"][k] for k in JS_MARKERS[:-1]) and not blocked and not errors
                        print("D1_BOOT_PASS",json.dumps(b),flush=True)
                        await page.wait_for_function("document.body && document.body.innerText.startsWith('{')",timeout=120000)
                        report=json.loads(await page.locator("body").inner_text())
                        assert report.get("status")=="PASS" and report.get("phase")=="factoryOnly"
                        checks=report.get("checks",{})
                        assert set(checks)==CHECKS and all(checks[k]=="PASS" for k in CHECKS)
                        assert report.get("mock_call_count")==6
                        assert workers and all(workers) and not blocked and not errors
                        assert (await safe_state())["failure"] is None
                        print("D1_FACTORY_11_PASS",json.dumps(sorted(CHECKS)),flush=True)
                    except Exception:
                        print("D1_STOP",json.dumps(await safe_state()),flush=True)
                        raise SystemExit(1)
                finally:
                    await ctx.close()
    finally:
        server.shutdown()
        server.server_close()
if __name__=="__main__":
    asyncio.run(main())
