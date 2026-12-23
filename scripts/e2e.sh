#!/bin/bash
# Installs the built jar in Keycloak's own image beside a stand-in for InternetData's API, and logs in and opens the
# sign-up page from addresses the API has answered for, through a test realm whose flows run the check: a clean one
# passes, a blocked country, a blocked network and Tor are each denied with their own message, and a VPN set to "otp"
# goes to OTP setup. Keycloak runs with --proxy-headers xforwarded, so each request's X-Forwarded-For is the address
# the check sees.
#
#   scripts/e2e.sh [<keycloak version>]

set -euo pipefail

cd "$(dirname "$0")/.."
KEYCLOAK="${1:-26.8.3}"
PYTHON_IMAGE="python:3.12.16-slim-bookworm"
CURL_IMAGE="curlimages/curl:8.17.0"
CLEAN=24.48.0.1
BRITISH=81.2.69.142
COMCAST=73.15.1.2
VPN=185.65.134.1
TOR=171.25.193.25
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
    -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin-test-password \
    -e JAVA_OPTS_APPEND="-Dinternetdata.api.url=http://${net}-stub:8080" \
    -v "$PWD/${jar}:/opt/keycloak/providers/internetdata-keycloak.jar:ro" \
    -v "$PWD/e2e/realm.json:/opt/keycloak/data/import/realm.json:ro" \
    "quay.io/keycloak/keycloak:${KEYCLOAK}" start-dev --import-realm --proxy-headers xforwarded > /dev/null
timeout 300 sh -c "until docker logs ${net}-kc 2>&1 | grep -q 'Listening on'; do sleep 3; done"

function login() {
    docker run --rm --network "$net" -e KC="http://${net}-kc:8080" -v "$PWD/e2e:/e2e:ro" "$CURL_IMAGE" sh /e2e/login.sh "$1"
}

function signup() {
    docker run --rm --network "$net" "$CURL_IMAGE" -s -o /dev/null -w '%{http_code}' -H "X-Forwarded-For: $1" \
        "http://${net}-kc:8080/realms/test/protocol/openid-connect/registrations?client_id=test-client&response_type=code&scope=openid&redirect_uri=http://localhost/cb"
}

failed=0
function expect() {
    if grep -q -- "$2" <<< "$3"; then
        echo "ok   $1"
    else
        echo "FAIL $1: wanted '$2', got: $3"
        failed=1
    fi
}

expect "a clean login passes" "302 http://localhost/cb?" "$(login "$CLEAN")"
expect "a login from a blocked country is denied, naming it" "Access from your country" "$(login "$BRITISH")"
expect "a login from a blocked network is denied, naming it" "Access from your network" "$(login "$COMCAST")"
expect "a Tor login is denied, naming Tor" "Access through Tor" "$(login "$TOR")"
expect "a VPN login goes to OTP setup" "CONFIGURE_TOTP" "$(login "$VPN")"
expect "a clean sign-up gets the form" "^200$" "$(signup "$CLEAN")"
expect "a sign-up from a blocked country is refused" "^403$" "$(signup "$BRITISH")"
expect "a Tor sign-up is refused" "^403$" "$(signup "$TOR")"
expect "the lookups name the extension first" "internetdata-keycloak/" "$(docker logs "${net}-stub" 2>&1)"
log="$(docker logs "${net}-kc" 2>&1)"
expect "the event of a denied login says what matched" 'internetdata_matched="country"' "$(grep 'type="LOGIN_ERROR"' <<< "$log")"
expect "and where it came from" 'internetdata_country="GB"' "$(grep 'type="LOGIN_ERROR"' <<< "$log")"
exit "$failed"
