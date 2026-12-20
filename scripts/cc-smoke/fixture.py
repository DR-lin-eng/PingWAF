"""Local-only integration fixture. All credentials and policies are ephemeral."""
import contextlib
import http.client
import json
import os
import secrets
import socket
import subprocess
import threading
import time
import urllib.parse
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

DOMAIN = "admission.example.test"
EMAIL = "admin@pingwaf.local"
INITIAL = "First!" + secrets.token_hex(15)
PASSWORD = "Second!" + secrets.token_hex(15)
JWT = secrets.token_hex(32)
SECRET = secrets.token_hex(32)


def eventually(check, seconds=45):
    deadline = time.monotonic() + seconds
    last = None
    while time.monotonic() < deadline:
        try:
            value = check()
            if value:
                return value
        except (OSError, http.client.HTTPException) as error:
            last = error
        time.sleep(0.25)
    raise AssertionError(f"Timed out waiting for {check!r}, last error {last}")


def request(port, path, method="GET", body=None, headers=None, source=1):
    conn = http.client.HTTPConnection(
        "127.0.0.1", port, timeout=8, source_address=(f"127.0.0.{source}", 0)
    )
    try:
        conn.request(method, path, body, headers or {})
        response = conn.getresponse()
        return response.status, response.headers, response.read()
    finally:
        conn.close()


class Origin(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    hits = Counter()
    lock = threading.Lock()
    # The isolated random-path fixture holds two origin responses to
    # exercise admission before the third origin connection can be made.
    release_paths = threading.Event()

    def log_message(self, *args):
        pass

    def serve(self):
        path = urllib.parse.urlsplit(self.path).path
        size = int(self.headers.get("Content-Length", 0))
        if size and len(self.rfile.read(size)) != size:
            return
        if self.headers.get("Transfer-Encoding") == "chunked":
            while True:
                line = self.rfile.readline()
                if not line:
                    return
                length = int(line.strip(), 16)
                if not length:
                    self.rfile.readline()
                    break
                if len(self.rfile.read(length + 2)) != length + 2:
                    return
        with self.lock:
            self.hits[path] += 1
        if path.startswith("/rp-slow/"):
            self.release_paths.wait(timeout=4)
        if path.startswith("/diagnostics/"):
            from diagnostics import respond
            return respond(self, path)
        status = 404 if path.startswith("/missing/") else {
            "/errors/401": 401, "/errors/404": 404, "/errors/500": 500,
        }.get(path, 200)
        data = b"from-test-origin"
        self.send_response(status)
        self.send_header("Content-Length", str(len(data)))
        cache = "public, max-age=120" if path.startswith("/rp-cache/") else "no-store"
        self.send_header("Cache-Control", cache)
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = serve


def start_origin(handler=Origin):
    httpd = ThreadingHTTPServer(("127.0.0.1", 18081), handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd


class Console:
    def __init__(self, email=EMAIL, password=PASSWORD):
        self.token = ""
        self.site = ""
        response = self.api("/auth/login", "POST", dict(email=email, password=password))
        self.token = response["access_token"]
        if response["user"]["must_change_password"]:
            self.api("/auth/password", "PUT", dict(current_password=password, new_password=PASSWORD))
            self.token = self.api("/auth/login", "POST", dict(email=email, password=PASSWORD))["access_token"]

    def api(self, path, method="GET", payload=None, expected=None):
        headers = {"Content-Type": "application/json"}
        if self.token:
            headers["Authorization"] = "Bearer " + self.token
        body = json.dumps(payload).encode() if payload is not None else None
        status, _, data = request(9080, "/api/v1" + path, method, body, headers)
        accepted = (200, 201, 204) if expected is None else expected
        if status not in accepted:
            raise AssertionError((path, status, data[:200] if status >= 400 else "unexpected success"))
        return json.loads(data) if data and status < 400 else None

    def update(self, path, payload, expected=None):
        return self.api(self.site + path, "PUT", payload, expected)

    def configure(self, rules, **options):
        current = self.api(self.site + "/challenge")
        saved = self.update("/challenge", dict(
            enabled=True, under_attack_mode=False, rate_threshold=100000,
            url_cc_rules=rules, url_cc_if_updated_at=current["updated_at"],
        ) | options)
        assert saved["url_cc_rules"] == rules
        return saved

    def samples(self):
        reports = self.api(self.site + "/challenge/url-status")
        return {v["name"]: v for r in reports if r.get("admission_supported") for v in r["items"]}


def edge(path, source=1, expected=200, *, method="GET", headers=None, body=None):
    hdr = {"Host": DOMAIN, "Accept": "application/json", "User-Agent": "Mozilla/5.0"}
    status, response, data = request(18080, path, method, body, hdr | (headers or {}), source)
    if status != expected:
        raise AssertionError((path, source, expected, status, data[:160]))
    if status == 200:
        assert data == b"from-test-origin"
    if status == 429:
        assert int(response["retry-after"]) > 0
        assert response["x-pingwaf-mitigated"] == "block"
        assert "no-store" in response["cache-control"]
    return response, data


def wait_for_edge():
    eventually(lambda: request(18080, "/ready-test", headers={"Host": DOMAIN, "User-Agent": "Mozilla/5.0"})[2] == b"from-test-origin")


@contextlib.contextmanager
def server(name, first=False):
    env = os.environ | dict(
        PINGWAF_DB_URL="postgres://pingwaf:smoke@db:5432/pingwaf",
        PINGWAF_ADMIN_PASSWORD=INITIAL, PINGWAF_SECRET_KEY=SECRET,
        PINGWAF_JWT_SECRET=JWT, PINGWAF_LISTEN_HTTP_ADDR="127.0.0.1:18080",
        PINGWAF_LISTEN_HTTPS_ADDR="127.0.0.1:18443", PINGWAF_ALLOW_REGISTRATION="false",
        RUST_LOG="warn",
    )
    args = [
        "./" + name, "all-in-one", "--tls-enabled=false", "--serve-frontend=false",
        "--admin-addr", "127.0.0.1:9080", "--grpc-addr", "127.0.0.1:9090",
        "--grpc-tls-mode", "off", "--heartbeat-interval-secs", "2", "--log-flush-interval-secs", "1",
    ]
    log = Path(name + ".log")
    with log.open("wb") as output:
        process = subprocess.Popen(args, env=env, stdout=output, stderr=output)
    try:
        def ready():
            if process.poll() is not None:
                raise AssertionError(f"{name} exited with {process.returncode}")
            return request(9080, "/healthz")[0] == 200
        eventually(ready)
        console = Console(password=INITIAL if first else PASSWORD)
        if first:
            site = console.api("/sites", "POST", dict(
                domain=DOMAIN, name="Smoke", upstream_address="127.0.0.1:18081",
            ))
        else:
            site = next(s for s in console.api("/sites")["items"] if s["domain"] == DOMAIN)
        console.site = "/sites/" + site["id"]
        wait_for_edge()
        yield console
    except BaseException:
        print(log.read_text()[-1800:])
        raise
    finally:
        process.terminate()
        try:
            process.wait(timeout=8)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def wait_for_database():
    def connected():
        with socket.create_connection(("db", 5432), 1):
            return True
    eventually(connected)
