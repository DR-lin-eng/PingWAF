"""Synthetic origin responses for local edge tests. No live database errors."""
import gzip
import time

SQL = b'{"error":"SQLSTATE[42000]: private-test-marker"}'
PHP = b"<b>Warning</b>: private-test-marker in <b>/example/index.php</b> on line <b>12</b>"


def respond(origin, path):
    kind = path.rsplit("/", 1)[-1]
    status = 200 if kind in ("ok", "stream", "large-ok") else 500
    body = PHP if kind in ("php", "chunked", "ok") else SQL
    mime = "text/html" if body == PHP else "application/json"
    if kind == "normal":
        body = b'{"error":"Please try again"}'
    if kind == "stream":
        body, mime = b"data: PHP Fatal error: stream fixture\n\n", "text/event-stream"
    if kind.startswith("large"):
        body = SQL + b" " * (270 * 1024)
    if kind == "expanded":
        body = SQL + b" " * (600 * 1024)
    # The gateway intentionally refuses an oversized 5xx at the
    # headers. Do not wait on the refused connection for a second request.
    if kind == "large":
        origin.close_connection = True
    origin.send_response(status)
    origin.send_header("Content-Type", mime)
    origin.send_header("Cache-Control", "no-store")
    origin.send_header("ETag", '"origin"')
    if kind in ("gzip", "expanded"):
        origin.send_header("Content-Encoding", "gzip")
        body = gzip.compress(body)
    if kind == "chunked":
        origin.send_header("Transfer-Encoding", "chunked")
        origin.end_headers()
        for segment in (body[:7], body[7:40], body[40:]):
            origin.wfile.write(b"%x\r\n" % len(segment) + segment + b"\r\n")
            origin.wfile.flush()
            time.sleep(0.03)
        origin.wfile.write(b"0\r\n\r\n")
        return
    origin.send_header("Content-Length", str(len(body)))
    origin.end_headers()
    origin.wfile.write(body)
