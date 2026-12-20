"""Serve the HTTP/2 loopback fixture for llm_h2.mjs via run.sh."""
import json
from pathlib import Path

from fixture import eventually, server, start_origin, wait_for_database
from llm_gateway import SETTINGS, settings, toggle
from llm_origin import ModelOrigin


class H2Origin(ModelOrigin):
    """Use another stream on the same connection to coordinate each half."""

    def do_GET(self):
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
            toggle(client, True)
        # Rebuild the listener with the updated ALPN policy.
        with server("candidate") as client:
            eventually(lambda: settings(client)["llm_gateway_nodes"]["enabled"] == 1)
            Path("h2-ready").touch()
            eventually(lambda: Path("h2-done").exists(), seconds=120)
    finally:
        origin.shutdown()
