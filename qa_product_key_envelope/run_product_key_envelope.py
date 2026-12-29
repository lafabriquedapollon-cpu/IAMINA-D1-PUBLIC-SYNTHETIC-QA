"""Real Chrome wrapped-DEK and product encrypted store unit.
Synthetic PRF substitutes in this runner only; no actual WebAuthn or grant.
"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from urllib.parse import urlsplit
import secrets

from playwright.sync_api import sync_playwright

ROOT=Path(__file__).resolve().parent
ASSETS={
    "/product_key_envelope.mjs":(ROOT/"product_key_envelope.mjs").read_bytes(),
    "/test_product_key_envelope.mjs":(ROOT/"test_product_key_envelope.mjs").read_bytes(),
    "/product_encrypted_store.mjs":(ROOT.parent/"qa_product_storage"/"product_encrypted_store.mjs").read_bytes(),
}
FIRST=[
    "PROOF_ONLY_HOST_CANNOT_PREPARE","A_WRAPPED_DEK_AND_RECORD","WRAPPED_KEY_ONLY_AT_REST",
    "DUPLICATE_REFUSES_WITHOUT_OVERWRITE","B_INDEPENDENT_WRAPPED_DEK",
]
SECOND=[
    "A_TAB_REOPEN_UNWRAP_READ","B_A_TAB_REOPEN_EXACT",
    "WRONG_PRF_CREDENTIAL_MISSING_REFUSED","KEY_LOCK_REFUSES_RECORD_ACCESS",
    "STALE_BINDING_NO_RECORD_CHANGE",
]

class Handler(BaseHTTPRequestHandler):
    def log_message(self,*_args): pass
    def do_GET(self):
        if self.path=="/":
            body=b"<!doctype html><meta charset=utf-8><title>Product key envelope QA</title>"
            mime="text/html"
        elif self.path in ASSETS:
            body=ASSETS[self.path];mime="application/javascript"
        else:
            self.send_error(404);return
        self.send_response(200)
        self.send_header("Content-Type",mime)
        self.send_header("Content-Length",str(len(body)))
        self.send_header("Cache-Control","no-store")
        self.send_header("X-Content-Type-Options","nosniff")
        self.end_headers();self.wfile.write(body)

def main():
    server=ThreadingHTTPServer(("127.0.0.1",0),Handler)
    thread=Thread(target=server.serve_forever,daemon=True);thread.start()
    port=server.server_address[1];url=f"http://127.0.0.1:{port}"
    outside=[]
    # Test-only random PRF substitutes; no persistence, logging or real key.
    data={name:list(secrets.token_bytes(32)) for name in ("a","b","wrong")}
    try:
        with sync_playwright() as pw:
            browser=pw.chromium.launch(channel="chrome",headless=True,chromium_sandbox=True)
            try:
                context=browser.new_context(service_workers="block")
                try:
                    def restrict(route):
                        parsed=urlsplit(route.request.url)
                        if parsed.scheme=="http" and parsed.netloc==f"127.0.0.1:{port}":route.continue_()
                        else:outside.append(True);route.abort()
                    context.route("**/*",restrict)
                    first=context.new_page()
                    response=first.goto(url+"/",wait_until="load",timeout=30000)
                    assert response and response.status==200 and first.evaluate("isSecureContext") is True
                    one=first.evaluate("""async data=>{
                        const m=await import('/test_product_key_envelope.mjs');
                        return await m.writePhase(data);
                    }""",data)
                    assert one==FIRST and not outside
                    first.close()
                    assert first.is_closed()
                    # New tab, same isolated browser origin and durable database.
                    second=context.new_page()
                    response=second.goto(url+"/",wait_until="load",timeout=30000)
                    assert response and response.status==200
                    two=second.evaluate("""async data=>{
                        const m=await import('/test_product_key_envelope.mjs');
                        return await m.reopenPhase(data);
                    }""",data)
                    assert two==SECOND and not outside
                    for marker in one+two: print("D1_PRODUCT_KEY_"+marker,flush=True)
                    print("D1_PRODUCT_KEY_ENVELOPE_UNIT_PASS_10_OF_10",flush=True)
                    second.close()
                finally:context.close()
            finally:browser.close()
    finally:
        for material in data.values():
            for i in range(len(material)):material[i]=0
        server.shutdown();server.server_close();thread.join(timeout=5)

if __name__=="__main__":main()
