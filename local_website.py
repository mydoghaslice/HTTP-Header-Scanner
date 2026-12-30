from http.server import BaseHTTPRequestHandler, HTTPServer

GOOD = {
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; script-src 'none'; form-action 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Embedder-Policy": "require-corp",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cache-Control": "no-store",
}

WEAK = {
    "Strict-Transport-Security": "max-age=0",
    "Content-Security-Policy": "default-src * 'unsafe-inline'",
    "X-Content-Type-Options": "sniff",
    "X-Frame-Options": "ALLOW-FROM https://example.com",
    "Referrer-Policy": "unsafe-url",
}

NONE = {

}

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        headers = GOOD if self.path == "/good" else WEAK if self.path == "/weak" else NONE if self.path == "/none" else {}
        self.send_response(200)
        for name, value in headers.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(b"test page")

HTTPServer(("127.0.0.1", 8000), Handler).serve_forever()