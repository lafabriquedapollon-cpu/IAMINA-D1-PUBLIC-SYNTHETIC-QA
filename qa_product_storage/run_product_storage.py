"""Chrome/WebCrypto/IndexedDB isolated product storage qualification.
Only dummy data and ephemeral non-extractable test keys; no patient or PRF.
"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from urllib.parse import urlsplit

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent
ASSETS = {
    "/product_encrypted_store.mjs": (ROOT / "product_encrypted_store.mjs").read_bytes(),
    "/test_product_encrypted_store.mjs": (ROOT / "test_product_encrypted_store.mjs").read_bytes(),
}
EXPECTED = [
    "A_ENCRYPT_WRITE_READ",
    "CIPHERTEXT_ONLY_AT_REST",
    "LOCK_REFUSES_READ_WRITE",
    "A_DB_CONNECTION_REOPEN_EXACT",
    "B_INDEPENDENT_SAME_RECORD_ID",
    "A_B_A_EXACT",
    "WRONG_KEY_REFUSED",
    "STALE_IDENTITY_NO_WRITE",
    "FRESH_IV_ON_REWRITE",
]


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_GET(self):
        if self.path == "/":
            body = b"<!doctype html><meta charset=utf-8><title>Product storage QA</title>"
            mime = "text/html"
        elif self.path in ASSETS:
            body = ASSETS[self.path]
            mime = "application/javascript"
        else:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)


def main():
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]
    url = f"http://127.0.0.1:{port}"
    outside = []
    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(channel="chrome",headless=True,
                                                  chromium_sandbox=True)
            try:
                context = browser.new_context(service_workers="block")
                try:
                    def restrict(route):
                        parsed=urlsplit(route.request.url)
                        if parsed.scheme=="http" and parsed.netloc==f"127.0.0.1:{port}":
                            route.continue_()
                        else:
                            outside.append(True)
                            route.abort()
                    context.route("**/*",restrict)
                    page=context.new_page()
                    response=page.goto(url+"/",wait_until="load",timeout=30000)
                    assert response and response.status==200
                    assert page.evaluate("isSecureContext") is True
                    result=page.evaluate("""async () => {
                        const test=await import('/test_product_encrypted_store.mjs');
                        return await test.run();
                    }""")
                    assert result==EXPECTED and not outside
                    for marker in result:
                        print("D1_PRODUCT_STORAGE_"+marker,flush=True)
                    print("D1_PRODUCT_STORAGE_UNIT_PASS_9_OF_9",flush=True)
                finally:
                    context.close()
            finally:
                browser.close()
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


if __name__=="__main__":
    main()
