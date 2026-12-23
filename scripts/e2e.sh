#!/bin/bash
# Installs the built jar in Keycloak's own image beside a stand-in for InternetData's API, then logs in and signs up
# through a test realm whose flows run the checks (e2e/test.py).
#
#   scripts/e2e.sh [<keycloak version>]

set -euo pipefail

cd "$(dirname "$0")/.."
KEYCLOAK="${1:-26.8.3}"
PYTHON_IMAGE="python:3.12.16-slim-bookworm"
ADMIN=admin-test-password
jar="$(ls target/internetdata-keycloak-*.jar | grep -v original | head -1)"
[ -f "$jar" ] || { echo "build the jar first: mvn package" >&2; exit 1; }
net="kc-e2e-$$"

function cleanup() {
    docker rm -f "${net}-kc" "${net}-stub" > /dev/null 2>&1 || true
    docker network rm "$net" > /dev/null 2>&1 || true
}
trap cleanup EXIT

docker network create "$net" > /dev/null
docker run -d --name "${net}-stub" --network "$net" -v "$PWD/e2e:/e2e:ro" "$PYTHON_IMAGE" python -u /e2e/stub.py > /dev/null
docker run -d --name "${net}-kc" --network "$net" \
    -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD="$ADMIN" \
    -e JAVA_OPTS_APPEND="-Dinternetdata.api.url=http://${net}-stub:8080" \
    -v "$PWD/${jar}:/opt/keycloak/providers/internetdata-keycloak.jar:ro" \
    -v "$PWD/e2e/realm.json:/opt/keycloak/data/import/realm.json:ro" \
    "quay.io/keycloak/keycloak:${KEYCLOAK}" start-dev --import-realm --proxy-headers xforwarded > /dev/null
timeout 300 sh -c "until docker logs ${net}-kc 2>&1 | grep -q 'Listening on'; do sleep 2; done"

docker run --rm --network "$net" -e KC="http://${net}-kc:8080" -e ADMIN="$ADMIN" -v "$PWD/e2e:/e2e:ro" \
    "$PYTHON_IMAGE" python -u /e2e/test.py || { docker logs "${net}-kc" 2>&1 | tail -5 | cut -c1-400; exit 1; }
if ! grep -q 'lookup.* internetdata-keycloak/' <<< "$(docker logs "${net}-stub" 2>&1)"; then
    echo "FAIL the lookups name the extension first"
    exit 1
fi
echo "ok   the lookups name the extension first"
