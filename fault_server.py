"""Local HTTPS server for session 2.
Answers probes with a fixed 404 or 200, and document hosts with a stub page.
"""

import base64
import hashlib
import shutil
import ssl
import subprocess
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

# Fixed, so the nftables DNAT rule is static and only the redirected address varies
FAULT_PORT = 44443

# Body for each status: 404 for http_error, 200 for success
RESPONSES = {
    404: b"nel-lab fabricated 404\n",
    200: b"nel-lab fabricated success\n",
}

# The cross-site frame's hostname
FRAME_HOST = "frame.nel-lab.test"

# Stub page served to every document host
DOCUMENT = b"<!doctype html><title>nel-lab</title><body></body>\n"

CERT_SUBJECT = "/CN=nel-lab-fault-server"
CERT_SAN = "subjectAltName=DNS:nel-lab-fault-server"


def openssl(args: list[str], stdin: bytes | None = None) -> bytes:
    return subprocess.run(["openssl", *args], input=stdin,
                          capture_output=True, check=True).stdout


# Key pin for --ignore-certificate-errors-spki-list: base64 SHA-256 of SPKI
def spki_pin(cert: Path) -> str:
    pubkey = openssl(["x509", "-in", str(cert), "-pubkey", "-noout"])
    der = openssl(["pkey", "-pubin", "-outform", "DER"], stdin=pubkey)
    return base64.b64encode(hashlib.sha256(der).digest()).decode("ascii")


# One server answers one status, so the handler reads it off the server it belongs to
class FaultHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    # Buffer the whole response so headers and body go out as one write
    wbufsize = -1
    # No Nagle, so a small trailing write is never delayed
    disable_nagle_algorithm = True

    # Serve the stub to document hosts and the fixed status to everything else
    def do_GET(self):
        host = (self.headers.get("Host") or "").rsplit(":", 1)[0].strip("[]").lower()
        # No Referrer-Policy on any document, so Chromium's default applies
        if host in self.server.document_hosts:
            self.respond(200, DOCUMENT, "text/html; charset=utf-8")
        else:
            self.respond(self.server.status, RESPONSES[self.server.status], "text/plain")

    def respond(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    # The console prints the run and nothing else
    def log_message(self, *_):
        pass


class FaultHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, status: int, document_hosts: frozenset,
                 context: ssl.SSLContext):
        self.status = status
        self.document_hosts = document_hosts
        self.ssl_context = context
        super().__init__(address, FaultHandler)

    def finish_request(self, request, client_address):
        self.RequestHandlerClass(self.ssl_context.wrap_socket(request, server_side=True),
                                 client_address, self)

    # Chromium drops handshakes when a batch ends; not an error
    def handle_error(self, *_):
        pass

# One cert for all hosts: the SPKI pin matches the key, not the name
class FaultServer:
    def __init__(self, status: int = 404, document_hosts=()):
        # Only statuses with a body in RESPONSES can be served
        if status not in RESPONSES:
            raise ValueError(f"no body for status {status}")
        self.certdir = Path(tempfile.mkdtemp(prefix="nel-lab-fault-"))
        cert, key = self.certdir / "cert.pem", self.certdir / "key.pem"
        openssl(["req", "-x509", "-newkey", "rsa:2048", "-nodes",
                  "-keyout", str(key), "-out", str(cert),
                  "-days", "1", "-subj", CERT_SUBJECT, "-addext", CERT_SAN])
        self.spki = spki_pin(cert)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certfile=str(cert), keyfile=str(key))
        self.server = FaultHTTPServer(
            ("127.0.0.1", FAULT_PORT), status,
            frozenset(host.lower() for host in document_hosts), context)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()
        shutil.rmtree(self.certdir)
