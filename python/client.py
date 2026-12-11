"""HTTPS client: connect, print what TLS negotiated, or why the connection was refused."""
import logging

# RHEL's Python logs a traceback for each hash the policy denies (MD5, SHA-1, ...) when
# hashlib is first imported. Harmless; keep it out of the demo output.
logging.disable(logging.CRITICAL)
import socket
import ssl
import sys

logging.disable(logging.NOTSET)

host, port, ca = sys.argv[1], int(sys.argv[2]), sys.argv[3]

ctx = ssl.create_default_context(cafile=ca)
try:
    with socket.create_connection((host, port), timeout=5) as raw:
        with ctx.wrap_socket(raw, server_hostname=host) as tls:
            name, version, bits = tls.cipher()
            subject = dict(x[0] for x in tls.getpeercert()["subject"])["commonName"]
            tls.sendall(f"GET / HTTP/1.0\r\nHost: {host}\r\n\r\n".encode())
            data = b""
            while chunk := tls.recv(4096):
                data += chunk
            body = data.decode(errors="replace").split("\r\n\r\n", 1)[-1]
except (ssl.SSLError, OSError) as e:
    print(f"REFUSED  {type(e).__name__}: {e}")
    sys.exit(1)
print(f"OK       {version}  {name}  ({bits}-bit)")
print(f"         server cert: CN={subject}")
print(f"         response:    {(body.strip().splitlines() or [''])[0][:100]}")
