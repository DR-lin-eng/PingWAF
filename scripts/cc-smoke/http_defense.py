"""Local HTTP defense acceptance tests. Use PINGWAF_SMOKE_SUITE=http via run.sh."""
import gzip
import json
import re
import time

from diagnostics import PHP, SQL
from fixture import DOMAIN, Origin, edge, eventually, request, server, start_origin, wait_for_database

SETTINGS = "/waf/settings"
VERIFY = "/_pingwaf/challenge/verify"
WINDOW = dict(mode="block", window_secs=60, duration_secs=90)
POLICY = dict(
    requests=dict(mode="block", method_policy="allow",
                  methods=["HEAD", "GET", "POST", "OPTIONS"], content_types=["application/json"]),
    headers=dict(mode="block", rules=[
        dict(name="X-Review", operator="contains", value="sample"),
        dict(name="X-Rejected", operator="present", value=""),
    ]),
    challenge=WINDOW | dict(threshold=2, unanswered_threshold=3),
    directory=WINDOW | dict(threshold=4, distinct_paths=3, ignore_static=True,
                            exclude_prefixes=["/missing/user"]),
    errors=dict(mode="block", include_success=False),
)
AUTO = dict(enabled=True, threshold=2, window_secs=60, duration_secs=180)


def get(path, ip=70, method="GET", headers=None, body=None):
    h = {"Host": DOMAIN, "User-Agent": "Mozilla/5.0", "Accept": "application/json"}
    return request(18080, path, method, body, h | (headers or {}), source=ip)


def configure(client):
    original = client.api(client.site + SETTINGS)
    assert original["http_defense"] == {}
    eventually(lambda: client.api(client.site + SETTINGS)["http_defense_nodes"]["supported"] > 0)
    for key, change in [
        ("requests", dict(methods=[])),
        ("headers", dict(rules=[dict(name="Cookie", operator="equals", value="test")])),
        ("directory", dict(distinct_paths=5)),
        ("directory", dict(exclude_prefixes=["/"])),
        ("challenge", dict(unanswered_threshold=1)),
        ("errors", dict(mode="bad")),
    ]:
        policy = POLICY | {key: POLICY[key] | change}
        client.update(SETTINGS, dict(http_defense=policy), (400,))
    saved = client.update(SETTINGS, dict(
        waf_enabled=True, mode="block", http_defense=POLICY, auto_ban=AUTO,
        http_defense_if_updated_at=original["updated_at"],
    ))
    assert saved["http_defense"] == POLICY
    client.update(SETTINGS, dict(http_defense={}, http_defense_if_updated_at=original["updated_at"]), (409,))
    eventually(lambda: get("/probe", 69, headers={"X-Rejected": "1"})[0] == 403)
    print("OK HTTP policy validation, live edge capability and stale-write rejection")
    return original


def filters(client):
    before = Origin.hits["/denied"]
    edge("/denied", 71, 403, method="DELETE", headers={"X-Review": "sample"})
    edge("/alive", 71)
    edge("/denied", 71, 403, headers={"X-Review": "Other-SAMPLE-value"})
    assert Origin.hits["/denied"] == before
    edge("/alive", 71, 403)
    edge("/alive", 72)
    edge("/allowed", 72, method="OPTIONS")
    edge("/allowed", 72, method="POST", headers={"Content-Type": "Application/JSON; charset=utf-8"}, body=b"{}")
    edge("/denied", 72, 403, method="POST", headers={"Content-Type": "text/plain"}, body=b"test")
    edge("/denied", 73, 403, method="POST", body=b"no type")
    edge("/denied", 74, 403, headers={"X-Rejected": ""})
    assert Origin.hits["/denied"] == before
    eventually(lambda: any(row["ip"] == "127.0.0.71" for row in client.api(client.site + "/blocked-ips")))
    client.api(client.site + "/blocked-ips/unblock", "POST", {"ip": "127.0.0.71"}, (202,))
    eventually(lambda: get("/alive", 71)[0] == 200)
    print("OK method, original header, media type, exact-once automatic bans and manual unblock")


def directory():
    ip = 75
    for name in ("a.jpg", "b.PNG", "c.css", "d.webp", "e.woff2", "f.js", "g.svg", "user/a", "user/b", "user/c"):
        edge("/missing/" + name, ip, 404)
    for i in range(5):
        edge("/missing/not-found?q=" + str(i), ip, 404)
    edge("/missing/user2", ip, 404)
    edge("/alive", ip)
    edge("/missing/file", ip, 404)
    edge("/alive", ip, 403)
    edge("/alive", 76)
    print("OK final origin 404 counts, static assets, prefix boundaries, query deduplication and IP separation")


def shield(client):
    for kind in ("php", "sql", "chunked", "gzip", "expanded", "normal"):
        status, headers, body = get("/diagnostics/" + kind, headers={"Accept-Encoding": "gzip"})
        assert status == 500, (kind, status)
        if headers.get("content-encoding") == "gzip":
            body = gzip.decompress(body)
        assert b"private-test-marker" not in body, kind
        assert headers.get("etag") is None and "no-store" in headers["cache-control"]
        if kind == "normal":
            assert json.loads(body) == {"error": "Please try again"}
        elif kind in ("sql", "gzip", "expanded"):
            assert json.loads(body) == {"error": "request_failed"}, (kind, len(body))
        else:
            assert body == b"The request could not be completed.", (kind, len(body))
    assert get("/diagnostics/ok")[2] == PHP
    extended = POLICY | dict(errors=dict(mode="block", include_success=True))
    client.update(SETTINGS, dict(http_defense=extended))
    eventually(lambda: get("/diagnostics/ok")[2] == b"The request could not be completed.")
    assert get("/diagnostics/stream")[2].startswith(b"data:")
    assert get("/diagnostics/large-ok")[2].startswith(SQL)
    status, _, body = get("/diagnostics/large")
    assert status == 502 and b"private-test-marker" not in body, (status, len(body))
    print("OK SQL/PHP masking, gzip and chunk boundaries, expansion cap, unchanged errors, 200 opt-in and SSE")


def challenge(client):
    original = client.api(client.site + "/challenge")
    client.update("/challenge", dict(enabled=True, under_attack_mode=True, exempt_paths=["/alive"]))
    page = {"Accept": "text/html", "Sec-Fetch-Mode": "navigate"}
    def issued(ip):
        status, _, body = get("/document", ip, headers=page)
        if status != 503:
            return None
        found = re.search(rb'requestId:\s*["\x27]([^"\x27]+)', body)
        assert found, "missing issued challenge"
        return found[1].decode()
    token = eventually(lambda: issued(77))
    def rejected(ip, challenge_id):
        body = json.dumps(dict(request_id=challenge_id, solution="", fingerprint_json="{}")).encode()
        return get(VERIFY, ip, "POST", {"Content-Type": "application/json"}, body)[0]
    for _ in range(3):
        assert rejected(78, token) == 403
        assert rejected(77, "unknown") == 403
    edge("/alive", 78)
    edge("/alive", 77)
    assert rejected(77, token) == 403
    edge("/alive", 77)
    assert rejected(77, token) == 403
    edge("/alive", 77, 403)
    for _ in range(3):
        assert issued(79)
    edge("/alive", 79)
    time.sleep(10.15)
    assert get("/document", 79, headers=page)[0] == 429
    edge("/alive", 79, 403)
    client.update("/challenge", {k: original[k] for k in ("enabled", "under_attack_mode", "exempt_paths")})
    eventually(lambda: get("/document", 80, headers=page)[0] == 200)
    print("OK invalid and foreign submissions ignored, failed challenge and unanswered-page bans")


def audit(client):
    site = client.site.rsplit("/", 1)[-1]
    def events(rule):
        data = client.api(f"/logs/security?site_id={site}&rule_id={rule}")
        return [e for e in data["items"] if e["rule_id"] == rule]

    for rule in ("http-method", "http-header", "http-content-type", "directory-scan",
                 "challenge-abuse", "error-disclosure", "error-shield-limit"):
        entries = eventually(lambda: events(rule))
        for entry in entries:
            assert entry["site_id"] == site and entry["request_id"]
            assert "private-test-marker" not in json.dumps(entry)
            assert "Other-SAMPLE-value" not in json.dumps(entry)

    def access(rule, path, action):
        def find():
            for event in events(rule):
                if event["path"] == path and event["action"] == action:
                    query = f"/logs/access?site_id={site}&request_id={event['request_id']}"
                    rows = client.api(query)["items"]
                    if rows:
                        return client.api("/logs/access/" + str(rows[0]["id"]))
            return None
        return eventually(find)

    for action in ("block", "monitor"):
        item = access("error-disclosure", "/diagnostics/php", action)
        assert not item.get("response_body")
        assert "private-test-marker" not in json.dumps(item)
    item = access("http-header", "/denied", "block")
    assert "Other-SAMPLE-value" not in json.dumps(item)
    print("OK persisted events, access-log correlation and diagnostic/header redaction")


def verify(client):
    original = configure(client)
    filters(client)
    directory()
    shield(client)
    challenge(client)
    client.update(SETTINGS, dict(mode="monitor"))
    eventually(lambda: get("/alive", 75)[0] == 200)
    for ip in [77, 79]:
        edge("/alive", ip)
    for i in range(6):
        edge("/missing/test-" + str(i), 80, 404, headers={"X-Review": "Sample"})
    edge("/alive", 80)
    assert get("/diagnostics/php")[2] == PHP
    audit(client)
    client.update(SETTINGS, dict(mode="block"))
    eventually(lambda: get("/diagnostics/php")[2] != PHP)
    edge("/alive", 80)
    client.update(SETTINGS, dict(mode=original["mode"], waf_enabled=original["waf_enabled"],
                                 http_defense={}, auto_ban=original["auto_ban"]))
    eventually(lambda: get("/diagnostics/php")[2] == PHP)
    print("OK observation clears live bans, no simulated penalties on promotion, disabled policy restores original response")


if __name__ == "__main__":
    wait_for_database()
    origin = start_origin()
    try:
        with server("candidate", first=True) as client:
            verify(client)
    finally:
        origin.shutdown()
