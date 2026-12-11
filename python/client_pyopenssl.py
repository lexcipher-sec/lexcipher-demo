"""HTTPS client on pyOpenSSL (system OpenSSL). Same output as client.py.

The standard `ssl` module hashes every peer certificate's public key with SHA-256 to check
it against CPython's distrust list. A profile that denies SHA-256 (NCS-1 ADVANCED) makes
that hash fail, so every certificate check fails. pyOpenSSL has no such check.
"""
import logging

logging.disable(logging.CRITICAL)
import socket
import sys

from cryptography import x509
from OpenSSL import SSL

logging.disable(logging.NOTSET)

host, port, ca = sys.argv[1], int(sys.argv[2]), sys.argv[3]

ctx = SSL.Context(SSL.TLS_CLIENT_METHOD)
ctx.set_min_proto_version(SSL.TLS1_2_VERSION)
ctx.load_verify_locations(ca)
ctx.set_verify(SSL.VERIFY_PEER, lambda conn, cert, err, depth, ok: bool(ok))
try:
    raw = socket.create_connection((host, port), timeout=5)
    raw.settimeout(None)  # pyOpenSSL needs a blocking socket (a timeout makes it non-blocking)
    tls = SSL.Connection(ctx, raw)
    tls.set_tlsext_host_name(host.encode())
    tls.set_connect_state()
    tls.do_handshake()
    cert = tls.get_peer_certificate(as_cryptography=True)
    names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    if host not in names.get_values_for_type(x509.DNSName):
        raise SSL.Error(f"certificate is not for {host}")
    tls.sendall(f"GET / HTTP/1.0\r\nHost: {host}\r\n\r\n".encode())
    data = b""
    while True:
        try:
            chunk = tls.recv(4096)
        except SSL.ZeroReturnError:
            break
        except SSL.SysCallError:
            if data:  # server closed without close_notify after its response (http.server)
                break
            raise
        if not chunk:
            break
        data += chunk
    body = data.decode(errors="replace").split("\r\n\r\n", 1)[-1]
except (SSL.Error, OSError, x509.ExtensionNotFound) as e:
    print(f"REFUSED  {type(e).__name__}: {e}")
    sys.exit(1)
cn = cert.subject.rfc4514_string()
print(f"OK       {tls.get_protocol_version_name()}  {tls.get_cipher_name()}  ({tls.get_cipher_bits()}-bit)")
print(f"         server cert: {cn}")
print(f"         response:    {(body.strip().splitlines() or [''])[0][:100]}")
