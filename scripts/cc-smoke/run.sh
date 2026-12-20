#!/usr/bin/env bash
# Exercise a locally built Linux binary against a disposable PostgreSQL.
# Optional PINGWAF_BASE_BIN exercises upgrade, downgrade and re-apply.
set -euo pipefail
cd "$(dirname "$0")/../.."
bin="${PINGWAF_BIN:-target/release/pingwaf}"
[[ -x "$bin" ]] || { echo "Set PINGWAF_BIN to an executable Linux build" >&2; exit 1; }
if [[ -n "${PINGWAF_BASE_BIN:-}" && ! -x "$PINGWAF_BASE_BIN" ]]; then
    echo "PINGWAF_BASE_BIN is not executable" >&2
    exit 1
fi
network=
database=
app=
cleanup() {
    if [[ -n "$app" ]]; then docker rm -fv "$app" >/dev/null; fi
    if [[ -n "$database" ]]; then docker rm -fv "$database" >/dev/null; fi
    if [[ -n "$network" ]]; then docker network rm "$network" >/dev/null; fi
}
trap cleanup EXIT
network=$(docker network create --internal "pingwaf-cc-smoke-$$-$RANDOM")
database=$(docker run -d --network "$network" --network-alias db --cpus 0.5 \
    --memory 480m --tmpfs /var/lib/postgresql/data:size=384m \
    -e POSTGRES_USER=pingwaf -e POSTGRES_DB=pingwaf -e POSTGRES_PASSWORD=smoke \
    postgres:17-alpine -c shared_buffers=32MB)
app=$(docker run -d --network "$network" --cpus 1.5 --memory 1400m \
    --pids-limit 256 -w /test python:3.13-slim sleep infinity)
docker cp "$bin" "$app:/test/candidate"
if [[ -n "${PINGWAF_BASE_BIN:-}" ]]; then
    docker cp "$PINGWAF_BASE_BIN" "$app:/test/baseline"
fi
docker cp scripts/cc-smoke/. "$app:/test/"
case "${PINGWAF_SMOKE_SUITE:-all}" in
    all) docker exec "$app" python3 -Bu suite.py ;;
    http) docker exec "$app" python3 -Bu http_defense.py ;;
    random-path) docker exec "$app" python3 -Bu random_path.py ;;
    *) echo "Expected PINGWAF_SMOKE_SUITE=all, http or random-path" >&2; exit 2 ;;
esac
