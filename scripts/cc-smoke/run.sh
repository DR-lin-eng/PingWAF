#!/usr/bin/env bash
# Exercise a locally built Linux binary against a disposable PostgreSQL.
# Optional PINGWAF_BASE_BIN exercises upgrade, downgrade and re-apply.
# PINGWAF_SMOKE_SUITE=llm-h2 additionally needs a Node client container
# and runs separately from the default HTTP/1.1 suites.
set -euo pipefail
cd "$(dirname "$0")/../.."
bin="${PINGWAF_BIN:-target/release/pingwaf}"
[[ -x "$bin" ]] || { echo "Set PINGWAF_BIN to an executable Linux build" >&2; exit 1; }
if [[ -n "${PINGWAF_BASE_BIN:-}" && ! -x "$PINGWAF_BASE_BIN" ]]; then
    echo "PINGWAF_BASE_BIN is not executable" >&2
    exit 1
fi
# The gateway fixture owns its origin and exercises downgrade on a
# separate clean database. Run both suites serially under the same caps.
if [[ "${PINGWAF_SMOKE_SUITE:-all}" = all ]]; then
    PINGWAF_SMOKE_SUITE=core bash scripts/cc-smoke/run.sh
    PINGWAF_SMOKE_SUITE=llm bash scripts/cc-smoke/run.sh
    exit 0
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
    core) docker exec "$app" python3 -Bu suite.py ;;
    http) docker exec "$app" python3 -Bu http_defense.py ;;
    random-path) docker exec "$app" python3 -Bu random_path.py ;;
    llm) docker exec "$app" python3 -Bu llm_gateway.py ;;
    llm-h2)
        docker exec -d "$app" sh -ec 'python3 -Bu llm_h2.py >/tmp/h2.log 2>&1 || touch h2-failed'
        docker exec "$app" sh -ec '
            for i in $(seq 1 90); do
                if test -f h2-ready; then exit 0; fi
                if test -f h2-failed; then break; fi
                sleep 1
            done
            tail -20 /tmp/h2.log
            exit 1'
        COPYFILE_DISABLE=1 tar --format=ustar -cf - -C scripts/cc-smoke llm_h2.mjs zstd.mjs | \
            docker run --rm -i --network "container:$app" --cpus 0.5 --memory 320m --pids-limit 64 \
                -w /checks node:26.14.0-bookworm-slim sh -ec 'tar -xf - && node llm_h2.mjs'
        docker exec "$app" touch h2-done
        ;;
    *) echo "Expected PINGWAF_SMOKE_SUITE=all, core, http, random-path, llm or llm-h2" >&2; exit 2 ;;
esac
