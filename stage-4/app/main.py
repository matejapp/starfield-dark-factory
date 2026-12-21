"""HTTP entry point for the exposure service (stage 1)."""

import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .service import Raw, Service

SERVICE = None


class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 256
    allow_reuse_address = True


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "exposure"
    disable_nagle_algorithm = True
    wbufsize = 65536

    def log_message(self, fmt, *args):
        pass

    def _read_body(self):
        te = (self.headers.get("Transfer-Encoding") or "").lower()
        if "chunked" in te:
            chunks = []
            while True:
                line = self.rfile.readline(65537).strip()
                try:
                    size = int(line.split(b";")[0] or b"0", 16)
                except ValueError:
                    size = 0
                if size == 0:
                    while True:
                        trailer = self.rfile.readline(65537)
                        if trailer in (b"\r\n", b"\n", b""):
                            break
                    break
                chunks.append(self.rfile.read(size))
                self.rfile.readline(65537)
            return b"".join(chunks)
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            n = 0
        return self.rfile.read(n) if n > 0 else b""

    def _send(self, status, payload):
        if payload is None:
            self.send_response(status)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if isinstance(payload, Raw):
            data, ctype = payload.data, payload.content_type
        else:
            data, ctype = json.dumps(payload, separators=(",", ":")).encode("utf-8"), "application/json"
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def route(self):
        try:
            raw = self._read_body()
            status, payload = SERVICE.handle(
                self.command,
                self.path,
                self.headers.get("Authorization"),
                self.headers.get("Idempotency-Key"),
                raw,
            )
        except Exception as exc:  # never leak a stack trace, never hang the client
            sys.stderr.write("internal error: %r\n" % (exc,))
            status = 500
            payload = {"error": {"code": "internal_error", "message": "internal error"}}
        self._send(status, payload)

    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = route


def main():
    global SERVICE
    port = int(os.environ.get("PORT", "8080"))
    SERVICE = Service(os.environ.get("DATA_DIR", "/data"))
    Server(("0.0.0.0", port), Handler).serve_forever()


if __name__ == "__main__":
    main()
