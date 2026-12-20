"""Use PINGWAF_SMOKE_SUITE=llm via run.sh in its isolated network."""
import gzip
import http.client
import json
from pathlib import Path

from diagnostics import SQL
from fixture import DOMAIN, PASSWORD, eventually, request, server, start_origin, wait_for_database
from llm_origin import FRAMES, ModelOrigin
from suite import permissions, rule

SETTINGS = "/waf/settings"
CHAT = "/v1/chat/completions"
PROMPT = "test-private-prompt: explain <script>alert(1)</script>"
HISTORY = [{"role": "user", "content": PROMPT}]
HEADERS = {"Host": DOMAIN, "Content-Type": "application/json; charset=utf-8",
           "Accept": "application/json", "User-Agent": "OpenAI/Python"}
REQUEST = dict(model="model-1", messages=HISTORY)
AUTO = dict(enabled=False, threshold=5, window_secs=60, duration_secs=300)


def send(path=CHAT, payload=REQUEST, ip=31, extra=None):
    body = json.dumps(payload).encode() if payload is not None else None
    return request(18080, path, "GET" if body is None else "POST", body, HEADERS | (extra or {}), ip)


def expect(status, path=CHAT, payload=REQUEST, ip=31, extra=None):
    code, headers, data = send(path, payload, ip, extra)
    assert code == status, (path, ip, code, status, data[:150])
    if code == 200:
        assert b"test-private-reply" in data
        assert "no-store" in headers.get("cache-control", ""), (path, headers.items())
    else:
        assert headers.get_content_type() == "application/json", (path, code, data[:100])
        assert json.loads(data)["error"]
    return headers, data


def settings(c):
    return c.api(c.site + SETTINGS)


def toggle(c, enabled):
    previous = settings(c)
    payload = dict(llm_gateway_enabled=enabled, llm_gateway_if_updated_at=previous["updated_at"])
    saved = c.update(SETTINGS, payload)
    assert saved["llm_gateway_enabled"] is enabled
    for key in ("advanced_mode", "paranoia_level", "mode", "auto_ban", "http_defense", "random_path_cc"):
        assert previous[key] == saved[key], key
    c.update(SETTINGS, payload, (409,))
    eventually(lambda: settings(c)["llm_gateway_nodes"] == dict(
        reporting=1, supported=1, enabled=int(enabled)))


def routes(c):
    for path, payload in [
        (CHAT, REQUEST), ("/v1/responses", dict(input=PROMPT)),
        ("/v1/messages", dict(messages=HISTORY)), ("/v1/messages/count_tokens", dict(messages=HISTORY)),
        ("/v1beta/models/gemini-2.5-flash:streamGenerateContent", dict(contents=[dict(parts=[dict(text=PROMPT)])])),
        ("/chat/completions", REQUEST), ("/compatible-mode/v1/chat/completions", REQUEST),
        ("/openai/deployments/test/chat/completions", REQUEST),
        ("/api/generate", dict(prompt=PROMPT)), ("/api/chat", dict(messages=HISTORY)),
        ("/v1/responses", dict(input="a" * 32768 + PROMPT, instructions="Explain SQL examples")),
        ("/v1/responses/input_tokens", dict(input=PROMPT)),
        ("/v1/embeddings", dict(input=PROMPT)), ("/v1/responses/compact", dict(input=PROMPT)),
    ]:
        expect(200, path, payload)
        assert ModelOrigin.seen[path][2] == json.dumps(payload).encode(), path
    for other in ["/v1/internal", CHAT + "/extra", "/admin" + CHAT, "/v1/files"]:
        assert send(other)[0] == 403, other
    expect(200, CHAT, REQUEST | {"metadata": PROMPT})
    expect(403, CHAT + "?q=%3Cscript%3Ealert(1)%3C/script%3E")
    expect(200, extra={"Content-Type": "text/plain"})
    expect(403, extra={"X-Reject": "1"})
    expect(403, extra={"User-Agent": "nikto"})
    c.api(c.site + "/rules", "POST", dict(name="Explicit prompt policy",
          expression='http.request.body contains "internal-only"', action="block", mode="block"))
    custom = dict(messages=[dict(role="user", content="internal-only")])
    eventually(lambda: send("/ordinary", custom)[0] == 403)
    expect(200, payload=custom)
    assert send("/ordinary", custom)[0] == 403
    print("OK provider bytes, exact routes, independent query and header rules, custom body rules only on ordinary routes")


def split_request(chunked):
    # Withhold the remainder until the origin actually reads the first bytes.
    # A proxy waiting for a complete JSON object deadlocks this handshake.
    path = "/v1/responses"
    first = ModelOrigin.prefix
    last = b'internal-only' + b'a' * (160 * 1024) + b'"}'
    ModelOrigin.received_first.clear()
    conn = http.client.HTTPConnection("127.0.0.1", 18080, timeout=10)
    try:
        conn.putrequest("POST", path, skip_host=True, skip_accept_encoding=True)
        for k, v in HEADERS.items():
            conn.putheader(k, v)
        conn.putheader("X-Fixture-Split", "yes")
        if chunked:
            conn.putheader("Transfer-Encoding", "chunked")
        else:
            conn.putheader("Content-Length", str(len(first) + len(last)))
        conn.endheaders()

        def part(data):
            return b"%x\r\n" % len(data) + data + b"\r\n" if chunked else data

        conn.send(part(first))
        assert ModelOrigin.received_first.wait(4), ("origin never received request prefix", chunked)
        conn.send(part(last))
        if chunked:
            conn.send(part(b""))
        response = conn.getresponse()
        assert response.status == 200 and response.read()
        _, headers, body = ModelOrigin.seen[path]
        assert body == first + last and headers.get("Accept-Encoding") == "identity"
    finally:
        conn.close()


def stream(path):
    mime, first, last = FRAMES[path]
    ModelOrigin.release.clear()
    ModelOrigin.stalled.clear()
    conn = http.client.HTTPConnection("127.0.0.1", 18080, timeout=7)
    try:
        conn.request("POST", path, b'{"stream":true}', HEADERS | {
            "Accept-Encoding": "gzip", "X-Fixture-Stream": "1"})
        response = conn.getresponse()
        assert response.status == (500 if path == "/v1/messages" else 200)
        assert response.headers.get_content_type() == mime
        assert ModelOrigin.seen[path][1].get("Accept-Encoding") == "identity"
        assert response.getheader("X-Accel-Buffering") == "no"
        assert response.getheader("Content-Encoding") is None
        assert response.read(len(first)) == first and not ModelOrigin.stalled.is_set()
        ModelOrigin.release.set()
        assert response.read() == last
    finally:
        ModelOrigin.release.set()
        conn.close()


def transfer(c):
    for chunked in (False, True):
        split_request(chunked)
    for raw, mime, encoding in [
        (b'{"arbitrary":"internal-only"', "application/json", {}),
        (gzip.compress(json.dumps(REQUEST).encode()), "application/json", {"Content-Encoding":"gzip"}),
        (b'--test\r\nContent-Disposition: form-data; name="file"; filename="a.php"\r\n\r\ninternal-only\r\n--test--\r\n',
         "multipart/form-data; boundary=test", {}),
    ]:
        status, _, _ = request(18080, CHAT, "POST", raw, HEADERS | {"Content-Type": mime} | encoding)
        assert status == 200 and ModelOrigin.seen[CHAT][2] == raw
    print("OK origin received first bytes before client finished, fixed length and chunked, long, malformed, gzip and multipart")
    for path in FRAMES:
        stream(path)
    headers, body = expect(429, extra={"X-Fixture-Error": "1"})
    assert headers["Retry-After"] == "35" and json.loads(body)["error"]["message"] == "provider quota"
    assert headers.get("x-pingwaf-mitigated") is None
    # Instructional output can itself quote database diagnostics.
    status, _, data = send(extra={"X-Fixture-Diagnostic": "200"})
    assert status == 200 and data == SQL
    status, _, data = send(extra={"X-Fixture-Diagnostic": "500"})
    assert status == 500 and data == SQL
    status, _, data = send("/ordinary", {}, extra={"X-Fixture-Diagnostic": "500"})
    assert status == 500 and json.loads(data) == {"error": "request_failed"}
    print("OK untouched model and error responses, error shield still active outside the API")
    c.api(c.site + "/cache-rules", "POST", dict(name="Catalog fixture",
          match_expression='http.request.uri.path eq "/v1/models"',
          edge_ttl_seconds=120, browser_ttl_seconds=0, enabled=True, cache_eligible=True))
    c.update("/bot-protection", dict(enabled=True, ua_analysis=True, action="block"))
    eventually(lambda: send("/not-an-api", None)[0] == 403)
    before = ModelOrigin.hits["/v1/models"]
    for _ in range(3):
        headers, _ = expect(200, "/v1/models", None)
        assert headers.get("x-cache-status") != "hit"
    assert ModelOrigin.hits["/v1/models"] - before == 3
    expect(200)
    c.update("/bot-protection", dict(enabled=False))
    print("OK first SSE and NDJSON frame before origin completion, origin 429, uncached model lists, SDK user agents")


def audit(c):
    secret_headers = {"Authorization": "Bearer test-private-auth", "X-Api-Key": "test-private-key",
                      "X-Goog-Api-Key": "test-private-google", "Referer": "https://example.test/?key=test-private-ref"}
    path = CHAT + "?key=test-private-query"
    expect(200, path, ip=55, extra=secret_headers)
    url, received, raw = ModelOrigin.seen[CHAT]
    assert url == path and raw == json.dumps(REQUEST).encode()
    for key in secret_headers:
        assert received.get(key) == secret_headers[key], key
    site = c.site.rsplit("/", 1)[-1]
    c.api("/blocked-ips/block", "POST", dict(site_id=site, ip="127.0.0.56",
          duration_seconds=180, reason="local fixture"), (202,))
    eventually(lambda: send("/v1/models", None, ip=56)[0] == 403)
    before = ModelOrigin.hits[CHAT]
    expect(403, path, ip=56, extra=secret_headers)
    assert ModelOrigin.hits[CHAT] == before
    for ip in [55, 56]:
        query = f"?site_id={site}&path={CHAT}&client_ip=127.0.0.{ip}"
        rows = eventually(lambda: c.api("/logs/access" + query)["items"])
        item = c.api("/logs/access/" + str(rows[0]["id"]))
        assert "test-private-" not in json.dumps(item)
        assert not any(item.get(key) for key in ("query_string", "request_headers", "request_body", "response_body"))
        if ip == 55:
            assert not item.get("response_headers") and item["response_size"] > 0
            assert item["request_body_size"] == len(raw)
        else:
            events = eventually(lambda: c.api("/logs/security" + query)["items"])
            assert any(e["rule_id"] == "ip_ban" for e in events)
            assert "test-private-" not in json.dumps(events)
    print("OK unmodified upstream credentials, IP ban before proxying, redacted access and security logs")


def limits(c):
    c.update("/basic-auth", dict(enabled=True, path="/v1/messages", match_type="exact",
             credentials=[dict(username="local", password=PASSWORD)], hide_credentials=True))
    eventually(lambda: send("/v1/messages")[0] == 401)
    headers, _ = expect(401, "/v1/messages")
    assert headers.get("WWW-Authenticate", "").startswith("Basic")
    c.update("/basic-auth", dict(enabled=False))
    c.configure([rule(CHAT, method="POST", ip_rpm=1)])
    eventually(lambda: CHAT in c.samples())
    expect(200, ip=60)
    headers, _ = expect(429, ip=60)
    assert int(headers["Retry-After"]) > 0
    expect(200, ip=61)
    c.configure([], under_attack_mode=True)
    browser = {"Accept": "text/html", "Sec-Fetch-Mode": "navigate", "User-Agent": "Mozilla/5.0"}
    eventually(lambda: send("/v1/models", None, 62, browser)[0] == 429)
    expect(429, "/v1/models", None, 62, browser)
    assert send("/ordinary", None, 63, browser)[0] == 503
    c.configure([])
    eventually(lambda: send(ip=64)[0] == 200)
    c.api("/settings/proxy", "PUT", dict(client_max_body_size="1KB"))
    eventually(lambda: send(payload=dict(messages=["a" * 2048]), ip=65)[0] == 413)
    headers, data = expect(413, payload=dict(messages=["a" * 2048]), ip=65)
    assert json.loads(data)["error"] == "payload_too_large"
    assert "no-store" in headers["Cache-Control"]
    expect(200, ip=65)
    print("OK Basic auth and challenge header, per-client CC, emergency JSON vs. HTML, deployment request size cap")


def check_gateway_coding():
    # Model clients opt in directly, without enabling ordinary site compression.
    status, headers, data = send(extra={"Accept-Encoding": "gzip, br, zstd"})
    assert status == 200 and headers.get("Content-Encoding") == "zstd"
    assert data.startswith(bytes.fromhex("28b52ffd"))
    assert "accept-encoding" in headers["Vary"].lower()
    assert ModelOrigin.seen[CHAT][1].get("Accept-Encoding") == "identity"
    for offer in ["gzip", "identity", "zstd;q=0", "identity, zstd;q=0.5", "*"]:
        headers, _ = expect(200, extra={"Accept-Encoding": offer})
        assert headers.get("Content-Encoding") is None
    print("OK explicit gateway Zstd negotiation with ordinary compression off and identity upstream")


def verify(c):
    assert not settings(c)["llm_gateway_enabled"]
    permissions(c)
    c.update(SETTINGS, {"llm_gateway_enabled": "true"}, (400, 422))
    c.update(SETTINGS, dict(waf_enabled=True, mode="block", advanced_mode=True, auto_ban=AUTO,
             http_defense=dict(errors=dict(mode="block", include_success=True),
                               headers=dict(mode="block", rules=[dict(
                                   name="X-Reject", operator="present", value="")]))))
    eventually(lambda: send()[0] == 403)
    toggle(c, True)
    check_gateway_coding()
    routes(c)
    transfer(c)
    audit(c)
    limits(c)
    toggle(c, False)
    assert send()[0] == 403
    toggle(c, True)
    expect(200)
    print("OK switch off and back on with independent settings preserved")


if __name__ == "__main__":
    wait_for_database()
    origin = start_origin(ModelOrigin)
    upgrade = Path("baseline").is_file()
    try:
        if upgrade:
            with server("baseline", first=True) as client:
                baseline_knows_gateway = "llm_gateway_enabled" in settings(client)
                assert not settings(client).get("llm_gateway_enabled", False)
        with server("candidate", first=not upgrade) as client:
            verify(client)
        if upgrade:
            with server("baseline") as client:
                assert ("llm_gateway_enabled" in settings(client)) == baseline_knows_gateway
                client.update(SETTINGS, dict(auto_ban=AUTO))
                if baseline_knows_gateway:
                    assert settings(client)["llm_gateway_enabled"]
                    eventually(lambda: send()[0] == 200)
                else:
                    eventually(lambda: send()[0] == 403)
            with server("candidate") as client:
                assert settings(client)["llm_gateway_enabled"]
                # On restart the old edge cache can serve until the first
                # full configuration sync. Check the actual node heartbeat.
                eventually(lambda: settings(client)["llm_gateway_nodes"]["enabled"] == 1)
                expect(200)
                check_gateway_coding()
                toggle(client, False)
                assert send()[0] == 403
                print("OK baseline, upgrade, rollback with legacy write, re-apply on the same database")
    finally:
        origin.shutdown()
