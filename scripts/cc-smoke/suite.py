"""Run only via run.sh against its private network and ephemeral database."""
import base64
import gzip
import json
import time
from pathlib import Path

from fixture import Console, Origin, PASSWORD, edge, eventually, server, start_origin, wait_for_database


def rule(path, **options):
    return dict(name=path, enabled=True, method="GET", path=path, match_type="exact",
                mode="throttle", ip_rpm=0, max_rps=0, max_inflight=0, min_rps=0) | options


LEGACY = [rule("/legacy", ip_rpm=1)]
ROOM = dict(active_ips=1, idle_secs=5, queue_size=2)
BURST = dict(requests=2, window_secs=3, cooldown_secs=3)
ERRORS = dict(status_codes=[401, 403], threshold=2, window_secs=30,
              cooldown_secs=5, include_basic_auth=False)
RULES = LEGACY + [
    rule("/sale", waiting_room=ROOM),
    rule("/fast", match_type="prefix", method="*", ip_burst=BURST),
    rule("/errors", match_type="prefix", error_limit=ERRORS),
    rule("/private", error_limit=ERRORS | dict(include_basic_auth=True)),
    rule("/watch", mode="monitor", ip_burst=BURST),
    rule("/js", mode="challenge", ip_burst=BURST),
    rule("/ignored", ip_burst=BURST),
]


def legacy(client, ip):
    assert client.api(client.site + "/challenge")["url_cc_rules"] == LEGACY
    eventually(lambda: client.api(client.site + "/challenge/url-status"))
    edge("/legacy", ip)
    edge("/legacy", ip, 429)
    edge("/legacy", ip + 1)
    print("OK base policy and independent client budgets")


def permissions(client):
    who = "viewer@example.test"
    client.api("/users", "POST", dict(email=who, password=PASSWORD, role="viewer"))
    viewer = Console(who)
    viewer.site = client.site
    for path in ["/challenge/url-status", "/challenge/random-path-status", "/challenge/hot-paths"]:
        viewer.api(client.site + path, expected=(403, 404))
    viewer.update("/challenge", {"url_cc_rules": []}, expected=(403, 404))
    viewer.api(client.site + "/waf/settings", expected=(403, 404))
    viewer.update("/waf/settings", {"http_defense": {}}, expected=(403, 404))
    viewer.update("/waf/settings", {"llm_gateway_enabled": True}, expected=(403, 404))
    print("OK other user has no access to site counters or policies")


def configure(client):
    before = client.api(client.site + "/challenge")
    invalid = [
        rule("/invalid", waiting_room=ROOM, method="POST"),
        rule("/invalid", ip_burst=BURST | dict(window_secs=0)),
        rule("/invalid", error_limit=ERRORS | dict(status_codes=[500])),
    ]
    for row in invalid:
        client.update("/challenge", dict(url_cc_rules=[row]), (400,))
    client.update("/basic-auth", dict(
        enabled=True, path="/private", match_type="exact",
        credentials=[dict(username="fixture", password=PASSWORD)], hide_credentials=True,
    ))
    client.update("/waf/settings", dict(waf_enabled=True, mode="block", advanced_mode=False))
    client.configure(RULES, exempt_paths=["/ignored"])
    client.update("/challenge", dict(url_cc_rules=[], url_cc_if_updated_at=before["updated_at"]), (409,))
    eventually(lambda: set(client.samples()) == {r["name"] for r in RULES})
    print("OK validation, optimistic update and version-bound heartbeat")


def admission(client):
    for i in range(2):
        edge(f"/fast/item?q={i}", 10, method="POST", body=b"normal")
    for i in range(3):
        h, body = edge("/fast/item", 10, 429, method="POST", headers={"Accept": "text/html"}, body=b"normal")
        assert json.loads(body)["error"] == "rate_limited"
        assert h["content-type"] == "application/json"
    edge("/fast-other", 10)
    edge("/fast/item", 11)
    for path in ["/watch", "/ignored"]:
        for _ in range(4):
            edge(path, 10)
    for i in range(2):
        edge("/js", 12)
    html = {"Accept": "text/html", "Sec-Fetch-Mode": "navigate"}
    h, _ = edge("/js", 12, 503, headers=html)
    assert h["x-pingwaf-mitigated"] == "challenge"
    h, _ = edge("/js", 12, 429, headers=html | {"Authorization": "Bearer fixture"})
    assert h["content-type"] == "application/json"

    edge("/sale", 20)
    h, body = edge("/sale", 21, 429, headers=html)
    assert h["refresh"] == h["retry-after"] and b"Waiting room" in body
    h, body = edge("/sale", 22, 429)
    assert h["refresh"] is None and json.loads(body)["error"] == "waiting_room"
    _, body = edge("/sale", 23, 429)
    assert json.loads(body)["error"] == "queue_full"
    edge("/sale", 21, 429)
    time.sleep(5.15)
    edge("/sale", 22, 429)
    edge("/sale", 21)
    assert Origin.hits["/sale"] == 2
    edge("/fast/item", 10)
    print("OK burst, expiry, API response, monitor, exemption, FIFO, queue full and seat release")

    for status in [401, 404, 500, 401]:
        edge(f"/errors/{status}", 30, status)
    edge("/errors/ok", 30, 429)
    edge("/errors/ok", 31)
    assert Origin.hits["/errors/ok"] == 1
    for _ in range(3):
        edge("/private", 33, 401)
    rejected = {"Authorization": "Basic " + base64.b64encode(b"fixture:rejected").decode()}
    for _ in range(2):
        edge("/private", 33, 401, headers=rejected)
    accepted = {"Authorization": "Basic " + base64.b64encode(("fixture:" + PASSWORD).encode()).decode()}
    edge("/private", 33, 429, headers=accepted)
    edge("/private", 34, headers=accepted)

    samples = eventually(lambda: (s if (s := client.samples()).get("/private", {}).get("error_hits") else None))
    assert samples["/errors"]["origin_errors"] == 2
    assert samples["/private"]["basic_auth_failures"] == 2
    assert samples["/watch"]["sample"]["observed"] == 2
    assert samples["/ignored"]["burst_hits"] == 0
    assert samples["/sale"]["admitted_from_queue"] == 1
    assert samples["/sale"]["queue_full_hits"] == 1
    assert samples["/fast"]["burst_hits"] == 1 and samples["/fast"]["cooldown_hits"] == 2
    print("OK final 4xx, Basic attempts, per-rule counters and no extra origin requests")


def upload(client):
    expression = 'http.request.uri.path eq "/upload" and http.request.body.file_ext in {"jsp" "php"}'
    payload = dict(name="File extensions", expression=expression, action="block", mode="monitor")
    client.api(client.site + "/rate-limit-rules", "POST", dict(name="wrong-stage", expression=expression), (400,))
    stored = client.api(client.site + "/rules", "POST", payload)
    endpoint = "/rules/" + stored["id"]
    client.update(endpoint, dict(action="allow"), (400,))
    headers = {"Content-Type": "multipart/form-data; boundary=demo"}
    data = (b'--demo\r\nContent-Disposition: form-data; name="file"; filename="demo.JSP"\r\n'
            b"Content-Type: application/octet-stream\r\n\r\nonly a fixture\r\n--demo--\r\n")
    edge("/upload", 40, method="POST", headers=headers, body=data)
    client.update(endpoint, dict(mode="block"))
    # A new policy revision reaches the edge after the preceding rule update.
    client.configure(RULES, exempt_paths=["/ignored"])
    eventually(lambda: client.samples())
    before = Origin.hits["/upload"]
    edge("/upload", 41, 403, method="POST", headers=headers, body=data)
    edge("/upload", 42, 403, method="POST", headers=headers | {"Content-Encoding": "gzip"}, body=gzip.compress(data))
    assert Origin.hits["/upload"] == before
    edge("/other", 43, method="POST", headers=headers, body=data)
    edge("/upload", 44, method="POST", headers=headers, body=data.replace(b"JSP", b"txt"))
    client.api(client.site + endpoint, "DELETE")
    print("OK multipart, gzip, path scope, blocked payload held back and non-WAF contexts rejected")


def emergency(client):
    client.configure(RULES, under_attack_mode=True, exempt_paths=["/ignored"])
    eventually(lambda: client.samples())
    for method in ["POST", "GET"]:
        h, data = edge("/service", 50, 429, method=method)
        assert h["content-type"] == "application/json" and json.loads(data)["retry_after"] > 0
    edge("/page", 51, 503, headers={"Accept": "text/html"})
    edge("/ignored", 52)
    client.api("/settings/defense", "PUT", dict(observation_mode=True))
    eventually(lambda: client.samples().get("/fast", {}).get("sample", {}).get("observe"))
    for _ in range(4):
        edge("/fast/item", 53)
    edge("/private", 53, 401)
    client.api("/settings/defense", "PUT", dict(observation_mode=False))
    client.configure(LEGACY, exempt_paths=[])
    eventually(lambda: set(client.samples()) == {"/legacy"})
    print("OK emergency mode, global observation, auth retained and legacy policy restored")


if __name__ == "__main__":
    wait_for_database()
    origin = start_origin()
    upgrade = Path("baseline").is_file()
    try:
        if upgrade:
            with server("baseline", first=True) as client:
                client.configure(LEGACY)
                legacy(client, 61)
        with server("candidate", first=not upgrade) as client:
            if upgrade:
                legacy(client, 63)
            permissions(client)
            configure(client)
            admission(client)
            upload(client)
            emergency(client)
            from http_defense import verify
            verify(client)
            from random_path import verify_random_paths
            random_saved = verify_random_paths(client)
            if upgrade:
                assert client.api(client.site + "/challenge")["enabled"]
                eventually(lambda: set(client.samples()) == {"/legacy"})
                # Leave every extension in the database in monitor mode.
                # Legacy control planes should still see the original four
                # auto-ban properties and keep the extension on other writes.
                from http_defense import POLICY, SETTINGS
                saved = {k: v | dict(mode="monitor") for k, v in POLICY.items()}
                active = client.update(SETTINGS, dict(http_defense=saved))
                auto = active["auto_ban"]
                assert client.update(SETTINGS, dict(auto_ban=auto))["http_defense"] == saved
        if upgrade:
            with server("baseline") as client:
                legacy(client, 65)
                old = client.api(client.site + SETTINGS)
                assert old["auto_ban"] == auto
                # An earlier binary may know neither extension or only HTTP
                # defense. Compare the policies it understands.
                if "http_defense" in old:
                    assert old["http_defense"] == saved
                if "random_path_cc" in old:
                    assert old["random_path_cc"] == random_saved
                client.update(SETTINGS, dict(paranoia_level=old["paranoia_level"]))
            with server("candidate") as client:
                legacy(client, 67)
                restored = client.api(client.site + SETTINGS)
                assert restored["auto_ban"] == auto and restored["http_defense"] == saved
                assert restored["random_path_cc"] == random_saved
                print("OK old reader and retained HTTP and random path controls after compatible writes")
                print("OK same database and cache after rollback and re-apply")
    finally:
        origin.shutdown()
