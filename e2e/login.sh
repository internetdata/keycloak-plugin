#!/bin/sh
# One login as alice from the address in $1, through Keycloak at $KC: prints the status of the credentials' POST
# and what came back (a redirect with a code, the denial, or the OTP step).
set -eu
jar=$(mktemp); page=$(mktemp)
auth="$KC/realms/test/protocol/openid-connect/auth?client_id=test-client&response_type=code&scope=openid&redirect_uri=http://localhost/cb"
curl -s -c "$jar" -b "$jar" -H "X-Forwarded-For: $1" "$auth" -o "$page"
action=$(sed -n 's/.*id="kc-form-login"[^>]*action="\([^"]*\)".*/\1/p' "$page" | sed 's/&amp;/\&/g' | head -1)
[ -n "$action" ] || action=$(grep -o 'action="[^"]*login-actions/authenticate[^"]*"' "$page" | head -1 | sed 's/^action="//; s/"$//; s/&amp;/\&/g')
code=$(curl -s -o "$page" -w '%{http_code} %{redirect_url}' -c "$jar" -b "$jar" -H "X-Forwarded-For: $1" \
    --data-urlencode username=alice --data-urlencode password=alice-test-password "$action")
echo "$1 -> $code"
grep -o -i "Access [^<]*allowed here[^<]*\|CONFIGURE_TOTP" "$page" | head -1 || true
