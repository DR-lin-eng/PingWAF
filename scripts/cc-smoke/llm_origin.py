"""Loopback model API fixture. No cloud requests or provider credentials."""
import threading
from urllib.parse import urlsplit

from diagnostics import SQL
from fixture import Origin

FRAMES = {
    "/v1/responses": ("text/event-stream", b'data: {"delta":"first"}\n\n', b"data: [DONE]\n\n"),
    "/v1/messages": ("application/json", b'{"error":', b'"stream failure"}'),
    "/api/chat": ("application/x-ndjson", b'{"done":false}\n', b'{"done":true}\n'),
}


class ModelOrigin(Origin):
    seen = {}
    release = threading.Event()
    stalled = threading.Event()
    received_first = threading.Event()
    prefix = b'{"input":"split-'

    def payload(self):
        if self.headers.get("Transfer-Encoding") != "chunked":
            size = int(self.headers.get("Content-Length", 0))
            if self.headers.get("X-Fixture-Split"):
                first = self.rfile.read(len(self.prefix))
                if first == self.prefix:
                    self.received_first.set()
                data = first + self.rfile.read(size - len(first))
            else:
                data = self.rfile.read(size)
            return data if len(data) == size else None
        chunks = []
        while line := self.rfile.readline():
            size = int(line.strip(), 16)
            if not size:
                self.rfile.readline()
                return b"".join(chunks)
            chunks.append(self.rfile.read(size))
            if (self.headers.get("X-Fixture-Split") and not self.received_first.is_set()
                    and b"".join(chunks).startswith(self.prefix)):
                self.received_first.set()
            if len(chunks[-1]) != size or self.rfile.read(2) != b"\r\n":
                return None
        return None

    def model(self):
        path = urlsplit(self.path).path
        if path == "/ready-test":
            return super().serve()
        raw = self.payload()
        # The proxy may send headers and then abort on a body verdict.
        # Only a complete body counts as a delivered inference request.
        if raw is None:
            self.close_connection = True
            return
        with self.lock:
            self.hits[path] += 1
            self.seen[path] = self.path, self.headers, raw
        if path in FRAMES and self.headers.get("X-Fixture-Stream"):
            mime, first, last = FRAMES[path]
            self.send_response(500 if path == "/v1/messages" else 200)
            self.send_header("Content-Type", mime + "; charset=utf-8")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            for part in [first, last]:
                self.wfile.write(b"%x\r\n" % len(part) + part + b"\r\n")
                self.wfile.flush()
                if part == first and not self.release.wait(5):
                    self.stalled.set()
            self.wfile.write(b"0\r\n\r\n")
            return
        if self.headers.get("X-Fixture-Diagnostic"):
            status, data = int(self.headers["X-Fixture-Diagnostic"]), SQL
        elif self.headers.get("X-Fixture-Error"):
            status, data = 429, b'{"error":{"message":"provider quota"}}'
        else:
            status, data = 200, b'{"result":"test-private-reply"}'
        self.send_response(status)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "public, max-age=120")
        self.send_header("X-Metadata", "test-private-metadata")
        if status == 429:
            self.send_header("Retry-After", "35")
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = model
