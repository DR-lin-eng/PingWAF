"""Bounded integration fixtures for the isolated loopback-only proxy in run.sh."""
import json
from concurrent.futures import ThreadPoolExecutor
import time
from fixture import DOMAIN, Origin, edge, eventually, request, server, start_origin, wait_for_database

SETTINGS = "/waf/settings"
STATUS = "/challenge/random-path-status"
POLICY = dict(mode="monitor", min_rps=1, new_percent=60, min_sources=2,
              max_rps=2, max_inflight=2, latency_ms=500, challenge_browsers=True,
              normal_paths=["/", "/article/{id}", "/user/{uuid}", "/assets/app.{hash}.js", "/normal/*"])
DOC = {"Accept": "text/html", "Sec-Fetch-Mode": "navigate"}


def sample(client, revision):
    reports = client.api(client.site + STATUS)
    for row in reports:
        if row["supported"] and (row.get("sample") or {}).get("revision") == revision:
            return row["sample"]


def save(client, policy):
    previous = client.api(client.site + SETTINGS)
    updated = client.update(SETTINGS, dict(
        random_path_cc=policy, random_path_if_updated_at=previous["updated_at"]))
    assert updated["random_path_cc"] == policy
    assert updated["http_defense"] == previous["http_defense"]
    assert updated["auto_ban"] == previous["auto_ban"]
    return updated["random_path_revision"]


def path_visit(name, source, extra=None):
    return request(18080, name, headers={
        "Host": DOMAIN, "Accept": "application/json", "User-Agent": "Mozilla/5.0",
    } | (extra or {}), source=source)


def batch(prefix, start):
    # Distinct loopback clients, one GET each. All fixture URLs return 200.
    paths = [f"/{prefix}a8x{i:03d}kq" for i in range(16)]
    before = sum(Origin.hits[p] for p in paths)
    codes = []
    for i, path in enumerate(paths):
        code, headers, body = path_visit(path, start + i)
        assert code in (200, 429), (code, path)
        if code == 429:
            assert headers["Content-Type"] == "application/json"
            assert headers["x-pingwaf-mitigated"] == "block"
            assert int(headers["Retry-After"]) > 0
            assert json.loads(body)["error"] == "rate_limited"
        codes.append(code)
    reached = sum(Origin.hits[p] for p in paths) - before
    assert reached == codes.count(200)
    return reached


def concurrency_and_recovery(client, revision):
    # Wait out the one-second rate budget, keeping the pressure level.
    time.sleep(1.15)
    before = sum(Origin.hits[p] for p in ("/rp-slow/one", "/rp-slow/two"))
    Origin.release_paths.clear()
    with ThreadPoolExecutor(max_workers=2) as pool:
        pending = [pool.submit(path_visit, "/rp-slow/" + name, ip)
                   for ip, name in [(184, "one"), (185, "two")]]
        try:
            eventually(lambda: sum(Origin.hits[p] for p in ("/rp-slow/one", "/rp-slow/two")) == before + 2,
                       seconds=2)
            edge("/rp-slow/third", 186, 429)
            assert not Origin.hits["/rp-slow/third"]
            edge("/stable?another=1", 187)
            edge("/article/2468", 188)
        finally:
            Origin.release_paths.set()
        assert all(result.result()[0] == 200 for result in pending)

    def recovered():
        current = sample(client, revision)
        if current and current["level"] == 0 and current["last_level"] >= 3 and current["inflight"] == 0:
            return current
    report = eventually(recovered, seconds=35)
    assert report["last_sources"] >= 2 and report["last_distinct_percent"] >= 65
    assert report["known_requests"] >= 1 and report["last_new_rps"] > 0
    edge("/after-idle", 189, headers=DOC)
    print("OK origin concurrency cap, learned page served while saturated and automatic recovery")


def verify_random_paths(client):
    previous = client.api(client.site + SETTINGS)
    assert previous["random_path_cc"]["mode"] == "off"
    saved_cc = client.api(client.site + "/challenge")
    client.update("/challenge", dict(enabled=True, rate_threshold=100000, under_attack_mode=False,
                                     exempt_paths=["/cc-exempt/*"]))
    for invalid in [dict(min_rps=0), dict(max_inflight=0), dict(min_sources=65),
                    dict(new_percent=101), dict(max_rps=0), dict(normal_paths=["/*"]),
                    dict(normal_paths=["/article/{bad}"])]:
        client.update(SETTINGS, dict(random_path_cc=POLICY | invalid), (400,))
    cache_rule = client.api(client.site + "/cache-rules", "POST", dict(
        name="Cache test", match_expression='http.request.uri.path starts_with "/rp-cache/"',
        edge_ttl_seconds=120, browser_ttl_seconds=0, enabled=True, cache_eligible=True))
    revision = save(client, POLICY)
    assert revision > 0
    client.update(SETTINGS, dict(random_path_cc=POLICY, random_path_if_updated_at=previous["updated_at"]), (409,))
    active = eventually(lambda: sample(client, revision))
    assert active["observe"]
    monitor = batch("mon", 100)
    assert monitor == 16
    eventually(lambda: (sample(client, revision) or {}).get("observed", 0) > 0)
    print("OK monitor preserved 16/16 origin responses from distinct clients and recorded simulated decisions")
    cache_path = "/rp-cache/stable.txt"
    eventually(lambda: path_visit(cache_path, 93)[1].get("x-cache-status") == "hit")
    live = POLICY | dict(mode="block")
    revision = save(client, live)
    active = eventually(lambda: sample(client, revision))
    assert not active["observe"] and not active["throttled"]
    # Learn a page across two complete healthy windows, never relying
    # on an operator exemption or a cache hit.
    edge("/stable?first=1", 140)
    time.sleep(2.15)
    edge("/stable?different=2", 141)
    eventually(lambda: (sample(client, revision) or {}).get("known_paths", 0) >= 1)
    for n in range(6):
        edge(f"/stable?q={n}", 140+n)
    reached = batch("first", 150)
    assert 0 < reached < 16, reached
    edge("/stable?known=1", 171)
    continued = batch("more", 16)
    assert continued == 0, continued
    print("OK further 16 fresh URLs all shed within the same budget while learned page passed")
    # The detector cannot rely on 404, an absent cookie or an exact hot URL.
    code, _, _ = path_visit("/unfamiliar", 177, {"Cookie": "unrelated=1", "Authorization": "Bearer fixture"})
    assert code == 429, code
    h, _ = edge("/new-document", 178, 503, headers=DOC)
    assert h["x-pingwaf-mitigated"] == "challenge"
    was = Origin.hits[cache_path]
    h, _ = edge(cache_path, 179)
    assert h.get("x-cache-status") == "hit" and Origin.hits[cache_path] == was
    for p in ["/", "/article/3456", "/user/9e770000-0000-4000-8000-000000000001",
              "/assets/app.9fffaeea.js", "/normal/item", "/cc-exempt/ping"]:
        edge(p, 180)
    edge("/write", 181, method="POST", body=b"test")
    edge("/new-script.js", 182, 429)
    edge("/normal-other/a", 183, 429)
    print(f"OK distributed HTTP 200 fixtures reached origin {reached}/16, plus cache hit, API 429, browser 503, writes and typed routes")
    concurrency_and_recovery(client, revision)

    def report():
        current = sample(client, revision)
        if current and current["throttled"] and current["challenged"] and current["cache_hits"]:
            return current
    stats = eventually(report)
    assert stats["known_requests"] >= 1 and stats["excluded"] >= 5
    assert stats["last_level"] >= 3
    assert stats["attempts"] == stats["throttled"] + stats["challenged"] + stats["admitted"]
    event = eventually(lambda: client.api("/logs/security?site_id=" + client.site.rsplit("/", 1)[1]
                                          + "&rule_id=random_path_cc")["items"])
    assert any(r["rule_id"] == "random_path_cc" and r["action"] == "block" for r in event)
    print("OK policy revision, access events and actual edge counters")
    assert any("concurrency" in e.get("waf_details", "") for e in event)
    client.api("/settings/defense", "PUT", dict(observation_mode=True))
    eventually(lambda: (sample(client, revision) or {}).get("observe"))
    assert batch("obs", 190) == 16
    client.api("/settings/defense", "PUT", dict(observation_mode=False))
    eventually(lambda: (sample(client, revision) or {}).get("observe") is False)
    edge("/after-observation", 210)
    client.update("/challenge", dict(enabled=False))
    eventually(lambda: any(r["supported"] and r.get("sample") is None
                           for r in client.api(client.site + STATUS)))
    assert batch("disabled", 214) == 16
    client.api(client.site + "/cache-rules/" + cache_rule["id"], "DELETE")
    save(client, POLICY)
    client.update("/challenge", {k: saved_cc[k] for k in ("enabled", "rate_threshold", "under_attack_mode", "exempt_paths")})
    print("OK global observation and CC-off keep new URLs reachable, old CC settings restored")
    return POLICY


if __name__ == "__main__":
    wait_for_database()
    origin = start_origin()
    try:
        with server("candidate", first=True) as client:
            verify_random_paths(client)
    finally:
        origin.shutdown()
