#!/bin/sh
# Runs the three ZAP scans against a live disposable scan target named
# rampart-scan-target on Docker network `scanlab`. Set SCANLAB_HOST_PATH to the
# absolute host path of this directory (for example /c/Work/research/rampart/.scanlab
# under MSYS, or $PWD/.scanlab on Linux).
set -u
WRK=${SCANLAB_HOST_PATH:?set SCANLAB_HOST_PATH to the absolute host path of .scanlab}
IMAGE=${ZAP_IMAGE:-ghcr.io/zaproxy/zaproxy:stable}
CH=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AUTH="http://rampart-scan-target:8080/realms/demo/protocol/openid-connect/auth?response_type=code&client_id=web&redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fcb&scope=openid&state=scanstate&code_challenge=$CH&code_challenge_method=S256"

scan() {
    name=$1
    target=$2
    MSYS_NO_PATHCONV=1 docker run --rm -e PYTHONUNBUFFERED=1 --network scanlab \
        -v "$WRK:/zap/wrk" "$IMAGE" \
        zap-full-scan.py -t "$target" -m 1 -T 5 \
        -r "zap-$name.html" -J "zap-$name.json" -w "zap-$name.md" -I \
        -z '-config scanner.threadPerHost=2 -config scanner.maxScanDurationInMins=4' \
        > "$WRK/zap-$name.out" 2>&1
    rc=$?
    echo "$rc" > "$WRK/zap-$name.exit"
    return "$rc"
}

scan auth "$AUTH"
scan admin 'http://rampart-scan-target:8080/admin/ui'
scan full 'http://rampart-scan-target:8080/'
