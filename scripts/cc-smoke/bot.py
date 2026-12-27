"""Bot JS behind a trusted CDN. Run with PINGWAF_SMOKE_SUITE=bot."""
from pathlib import Path

from fixture import DOMAIN, Origin, eventually, request, server, start_origin, wait_for_database


def configure(client):
    # Two distinct loopback peers stand in for CDN edge nodes. Only the
    # site IP group grants header trust. There is no IP access whitelist.
    group = client.api("/ip-groups", "POST", dict(
        name="Test CDN", ip_ranges=["127.0.0.10/32", "127.0.0.11/32"],
        enabled=True, apply_access=False, is_global=True,
    ))
    client.update("", dict(trust_proxy_headers=True, trusted_header="CF-Connecting-IP",
                           trust_last_hop=True, trusted_proxy_group_ids=[group["id"]]))
    client.update("/challenge", dict(enabled=False, browser_integrity_check=True,
                                     base_difficulty=8, max_difficulty=12))
    client.update("/bot-protection", dict(enabled=True, ua_analysis=True,
                                          js_detection=True, action="challenge"))
    headers = {"Host": DOMAIN, "Accept": "text/html", "User-Agent": "Mozilla/5.0 Chrome/120",
               "CF-Connecting-IP": "2001:db8::1"}
    eventually(lambda: request(18080, "/", headers=headers, source=10)[0] == 503)


def audit(client):
    site = client.site.rsplit("/", 1)[-1]
    query = f"/logs/access?site_id={site}&path=/_pingwaf/challenge/verify&client_ip=192.0.2.40"
    def correlated():
        rows = client.api(query)["items"]
        for row in rows:
            if row["status_code"] == 200:
                group = [r for r in rows if r["request_id"] == row["request_id"]]
                if any(r["status_code"] == 403 for r in group):
                    return group
    for row in eventually(correlated):
        entry = client.api("/logs/access/" + str(row["id"]))
        assert entry["client_ip"] == "192.0.2.40"
        for key in ("request_body", "response_body", "request_headers", "response_headers"):
            assert not entry.get(key), key
    print("OK correlated verify 403 and 200, no stored headers or bodies")

    confirm = "/_pingwaf/challenge/confirm"
    def confirmed():
        rows = client.api(f"/logs/access?site_id={site}&path={confirm}&status_code=200")["items"]
        return rows if len(rows) >= 2 else None

    for row in eventually(confirmed):
        related = client.api(f"/logs/access?site_id={site}&request_id={row['request_id']}")["items"]
        sequence = {(r["method"], r["status_code"], r["client_ip"], r["protocol"]) for r in related}
        assert ("GET", 503, "192.0.2.52", "HTTP/2.0") in sequence
        assert ("POST", 403, "127.0.0.11", "HTTP/2.0") in sequence
        assert ("GET", 200, "192.0.2.52", "HTTP/2.0") in sequence
        for item in related:
            if item["path"] not in (confirm, "/_pingwaf/challenge/verify"):
                continue
            entry = client.api("/logs/access/" + str(item["id"]))
            for key in ("request_body", "response_body", "request_headers", "response_headers", "query_string"):
                assert not entry.get(key), key
    assert not Origin.hits[confirm]
    print("OK correlated HTTP/2 GET 503, POST 403 and GET 200, no tickets logged or sent to origin")


if __name__ == "__main__":
    wait_for_database()
    origin = start_origin()
    try:
        with server("candidate", first=True) as console:
            console.update("/ssl-settings", dict(http1_enabled=True, http2_enabled=True))
        # Rebuild the TLS listener before enabling Bot. The fixture's
        # startup health probe is a non-browser client.
        with server("candidate") as console:
            configure(console)
            Path("bot-ready").touch()
            eventually(lambda: Path("bot-done").exists(), seconds=120)
            audit(console)
    finally:
        origin.shutdown()
