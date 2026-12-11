"""HTTPS server. It picks no ciphers of its own: the system crypto policy decides."""
import logging

# RHEL's Python logs a traceback for each hash the policy denies (MD5, SHA-1, ...) when
# hashlib is first imported. Harmless; keep it out of the demo output.
logging.disable(logging.CRITICAL)
import ssl
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

cert, key, port = sys.argv[1], sys.argv[2], int(sys.argv[3])


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        # The handshake runs here (not in accept) so a refused one is logged with its reason.
        try:
            self.request.do_handshake()
        except (ssl.SSLError, OSError) as e:
            reason = getattr(e, "reason", None) or str(e)
            print(f"[python-server] {self.client_address[0]} handshake refused: {reason}", flush=True)
            raise
        super().setup()

    def do_GET(self):
        tls = self.connection
        name, version, bits = tls.cipher()
        body = f"Hello, world! (python server, {version}, {name})\n".encode()
        print(f"[python-server] {self.client_address[0]} {version} {name}", flush=True)
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


logging.disable(logging.NOTSET)

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.minimum_version = ssl.TLSVersion.TLSv1_2
# OpenSSL encrypts session tickets with AES-256-CBC. A profile that denies CBC would break
# every handshake, so use stateful resumption instead.
ctx.options |= ssl.OP_NO_TICKET
ctx.load_cert_chain(cert, key)

class Server(ThreadingHTTPServer):
    def handle_error(self, request, client_address):
        pass  # refused handshakes are already logged by Handler.setup


srv = Server(("0.0.0.0", port), Handler)
srv.socket = ctx.wrap_socket(srv.socket, server_side=True, do_handshake_on_connect=False)
print(f"[python-server] listening on https://0.0.0.0:{port}", flush=True)
srv.serve_forever()
