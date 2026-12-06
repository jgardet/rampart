#!/bin/sh
set -u
B=http://rampart-scan-target:8080
CH=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AUTH="$B/realms/demo/protocol/openid-connect/auth?response_type=code&client_id=web&redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fcb&scope=openid&state=scanstate&code_challenge=$CH&code_challenge_method=S256"
line() { printf '\n## %s\n' "$1"; }
line healthz
curl -sS -o - -w '\nHTTP %{http_code}\n' "$B/healthz"
line discovery-headers
curl -sS -D - -o /dev/null "$B/realms/demo/.well-known/openid-configuration" | sed -n '1,15p'
line auth-page-headers
curl -sS -D - -o /tmp/auth.html "$AUTH" | sed -n '1,20p'
printf 'auth page bytes: '; wc -c < /tmp/auth.html
line unregistered-redirect-uri
curl -sS -D /tmp/bad.headers -o /tmp/bad.html "$B/realms/demo/protocol/openid-connect/auth?response_type=code&client_id=web&redirect_uri=http%3A%2F%2Fevil.example%2Fcb&scope=openid&state=x&code_challenge=$CH&code_challenge_method=S256"
sed -n '1,14p' /tmp/bad.headers
printf 'location present: '; grep -i '^location:' /tmp/bad.headers 2>/dev/null || echo no
line missing-pkce-redirects-error
curl -sS -D - -o /dev/null "$B/realms/demo/protocol/openid-connect/auth?response_type=code&client_id=web&redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fcb&scope=openid&state=x" | sed -n '1,12p'
line login-csrf-proof
curl -sS -D - -o /dev/null -X POST -H 'Content-Type: application/x-www-form-urlencoded' --data "response_type=code&client_id=web&redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fcb&scope=openid&state=csrfproof&code_challenge=$CH&code_challenge_method=S256&username=alice&password=scan-password-not-real" "$B/realms/demo/protocol/openid-connect/auth" | sed -n '1,20p'
line admin-login-csrf-proof
curl -sS -D - -o /dev/null -X POST -H 'Content-Type: application/x-www-form-urlencoded' --data "token=scan-admin-token-not-real" "$B/admin/ui/login" | sed -n '1,16p'
line userinfo-without-token
curl -sS -D - -o - "$B/realms/demo/protocol/openid-connect/userinfo" | sed -n '1,14p'
line admin-api-without-token
curl -sS -D - -o - "$B/admin/realms/demo/users" | sed -n '1,14p'
line admin-ui-headers
curl -sS -D - -o /tmp/admin.html "$B/admin/ui" | sed -n '1,20p'
line passkey-cross-origin
curl -sS -o - -w '\nHTTP %{http_code}\n' -X POST -H 'Origin: https://evil.example' -H 'Content-Type: application/json' --data '{}' "$B/realms/demo/account/passkeys/register/start"
line xss-state-escaped
PAYLOAD='%22%3E%3Cscript%3Ealert(1)%3C%2Fscript%3E'
curl -sS "$B/realms/demo/protocol/openid-connect/auth?response_type=code&client_id=web&redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fcb&scope=openid&state=$PAYLOAD&code_challenge=$CH&code_challenge_method=S256" -o /tmp/xss.html
if grep -q '<script>alert' /tmp/xss.html; then echo 'raw script present: YES'; else echo 'raw script present: NO'; fi
