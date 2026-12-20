"""Serve the HTTP/2 loopback fixture for llm_h2.mjs via run.sh."""
import base64
import json
from pathlib import Path

from fixture import eventually, server, start_origin, wait_for_database
from llm_gateway import SETTINGS, settings, toggle
from llm_origin import ModelOrigin


class H2Origin(ModelOrigin):
    """Use another stream on the same connection to coordinate each half."""

    def do_POST(self):
        if not self.headers.get("X-Fixture-Wire"):
            return self.model()
        body = self.payload()
        if body is None:
            self.close_connection = True
            return
        result = json.dumps(dict(
            encoding=self.headers.get("Content-Encoding"),
            wire=base64.b64encode(body).decode(),
        )).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(result)))
        self.end_headers()
        self.wfile.write(result)

    def do_GET(self):
        if self.path.startswith("/coding/") or self.headers.get("X-Fixture-Zstd"):
            frame = self.headers.get("X-Fixture-Zstd")
            data = base64.b64decode(frame, validate=True) if frame else json.dumps(
                dict(fixture="model-gateway", text="ordinary data " * 128)).encode()
            self.send_response(200)
            # The JSON error shield deliberately drops validators. Exercise
            # the ETag of a static asset outside that filter separately.
            mime = "application/json" if self.path in ("/coding/ordinary", "/coding/shielded") else "application/javascript"
            self.send_header("Content-Type", mime)
            self.send_header("Content-Length", str(len(data)))
            if self.path == "/coding/cached":
                self.send_header("Cache-Control", "public, max-age=120")
            if self.path == "/coding/fixed":
                self.send_header("Cache-Control", "no-transform")
            self.send_header("ETag", '"fixture"')
            if frame:
                self.send_header("Content-Encoding", "zstd")
            self.send_header("X-Origin-Offer", self.headers.get("Accept-Encoding", ""))
            self.end_headers()
            self.wfile.write(data)
            return
        if self.path != "/v1/models":
            return self.model()
        step = self.headers.get("X-Test-Step")
        if step == "reset":
            self.received_first.clear()
            self.stalled.clear()
            self.release.clear()
        elif step == "seen":
            self.received_first.wait(6)
        elif step == "release":
            self.release.set()
        state = json.dumps(dict(
            received=self.received_first.is_set(), stalled=self.stalled.is_set(),
        )).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(state)))
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(state)


if __name__ == "__main__":
    wait_for_database()
    origin = start_origin(H2Origin)
    try:
        with server("candidate", first=True) as client:
            client.update(SETTINGS, dict(
                waf_enabled=True, mode="block", advanced_mode=True,
                http_defense=dict(errors=dict(mode="block", include_success=True))))
            client.update("/ssl-settings", dict(http1_enabled=True, http2_enabled=True))
            client.update("/cache-settings", dict(response_compression_enabled=True))
            client.api(client.site + "/rules", "POST", dict(
                name="Zstd request fixture", action="block", mode="block",
                expression='http.request.body contains "zstd-sentinel"'))
            client.api(client.site + "/cache-rules", "POST", dict(
                name="Zstd cache fixture", match_expression='http.request.uri.path eq "/coding/cached"',
                edge_ttl_seconds=120, browser_ttl_seconds=0, enabled=True, cache_eligible=True))
            toggle(client, True)
        # Rebuild the listener with the updated ALPN policy.
        with server("candidate") as client:
            eventually(lambda: settings(client)["llm_gateway_nodes"]["enabled"] == 1)
            Path("h2-ready").touch()
            eventually(lambda: Path("h2-done").exists(), seconds=120)
    finally:
        origin.shutdown()
