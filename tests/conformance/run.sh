#!/usr/bin/env bash
# Runs OpenID conformance plans against a fully native Forseti behind a TLS front.
# See README.md next to this file.
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
OUT="$ROOT/target/conformance"

PLANS=${PLANS:-basic config}
CONTAINER=${CONTAINER:-podman}
KEEP=${KEEP:-0}
FORSETI_BIN=${FORSETI_BIN:-$ROOT/target/debug/forseti}
SEED_BIN=${SEED_BIN:-$ROOT/target/debug/examples/seed_conformance_native}
export FORSETI_CONFIG_PATH="${FORSETI_CONFIG_PATH:-$ROOT/config.ci.native-oauth.toml}"

ISSUER=https://localhost:3443
SUITE_URL=http://127.0.0.1:8089
SUITE_REPO=https://gitlab.com/openid/conformance-suite.git
SUITE_TAG=release-v5.3.3
SUITE_COMMIT=7d420f716e49d44f8a6b04f0a3e240ad6d68ab55
SERVER_IMAGE=registry.gitlab.com/openid/conformance-suite@sha256:377ab51f011d821c4b6f7729053e85adf062d691e51a3615f40507fd900a2436
NGINX_IMAGE=registry.gitlab.com/openid/conformance-suite/nginx@sha256:d80183af68cb51c72c86b498780d94d6192cbc6adcc70a7d28ac6a01eff0d0db
MONGO_IMAGE=docker.io/library/mongo@sha256:b415b12f638e2685d06c58ab7fb5943577c50fadec6d9340ef67d21aeac72070
PYTHON_IMAGE=docker.io/library/python@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
CONTAINERS="forseti-conf-nginx forseti-conf-server forseti-conf-mongo"

die() {
    echo "conformance: $*" >&2
    exit 1
}

# Prints "<suite plan> <config file> <modules expected>" for a plan name.
plan_spec() {
    static='[client_registration=static_client]'
    case "$1" in
        basic) echo "oidcc-basic-certification-test-plan[server_metadata=discovery]$static forseti-native.json 35" ;;
        config) echo "oidcc-config-certification-test-plan forseti-native.json 1" ;;
        formpost) echo "oidcc-formpost-basic-certification-test-plan[server_metadata=discovery]$static forseti-native.json 35" ;;
        rp-logout) echo "oidcc-rp-initiated-logout-certification-test-plan$static[response_type=code] forseti-native-nobc.json 11" ;;
        bc-logout) echo "oidcc-backchannel-rp-initiated-logout-certification-test-plan$static[response_type=code] forseti-native.json 2" ;;
        *) return 1 ;;
    esac
}

# Fails on a failed, unknown or interrupted module, and on fewer modules than expected.
# The runner exits 0 in some of these cases.
scan() {
    log=$1
    want=$2
    esc=$(printf '\033')
    results=$(sed "s/${esc}\[[0-9;]*m//g" "$log" | grep -E 'Test \[[0-9]+:[0-9]+\] .* - result ' || true)
    if printf '%s\n' "$results" | grep -E ' - result (FAILED|UNKNOWN|INTERRUPTED)' >&2; then
        echo "conformance: $log has failed, unknown or interrupted modules" >&2
        return 1
    fi
    got=$(printf '%s\n' "$results" | grep -c ' - result ' || true)
    if [ "$got" -lt "$want" ]; then
        echo "conformance: $log has $got module results, expected $want" >&2
        return 1
    fi
}

if [ "${1:-}" = "--scan" ]; then
    scan "$2" "$3"
    exit 0
fi

for plan in $PLANS; do
    plan_spec "$plan" >/dev/null || die "unknown plan '$plan' (basic, config, formpost, rp-logout, bc-logout)"
done
[ -x "$FORSETI_BIN" ] || die "$FORSETI_BIN is missing: cargo build --bin forseti --no-default-features --features identity-native,oauth-native"
[ -x "$SEED_BIN" ] || die "$SEED_BIN is missing: cargo build --no-default-features --features identity-native,oauth-native --example seed_conformance_native"
for tool in "$CONTAINER" openssl git curl jq; do
    command -v "$tool" >/dev/null || die "$tool is not on PATH"
done
# Forseti posts back-channel logout tokens to the suite under this name.
getent hosts host.containers.internal | grep -q '^127\.0\.0\.1' ||
    die "host.containers.internal must resolve to 127.0.0.1 (add it to /etc/hosts)"
for port in 3000 8081 3443 8089 8091 27017; do
    if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then
        die "port $port is in use"
    fi
done 2>/dev/null

FORSETI_PID=
cleanup() {
    status=$?
    trap - EXIT INT TERM
    for c in $CONTAINERS; do
        "$CONTAINER" logs "$c" >"$OUT/$c.log" 2>&1 || true
    done
    if [ "$KEEP" = 1 ]; then
        echo "conformance: left running: Forseti (pid $FORSETI_PID), $CONTAINERS; suite UI at $SUITE_URL/" >&2
    else
        [ -n "$FORSETI_PID" ] && kill "$FORSETI_PID" 2>/dev/null || true
        "$CONTAINER" rm -f $CONTAINERS >/dev/null 2>&1 || true
    fi
    exit "$status"
}

mkdir -p "$OUT/tls" "$OUT/results" "$OUT/expected"
rm -f "$OUT"/forseti.db* "$OUT"/*.log "$OUT"/results/* "$OUT"/expected/*

if [ "$(git -C "$OUT/suite" rev-parse HEAD 2>/dev/null || true)" != "$SUITE_COMMIT" ]; then
    rm -rf "$OUT/suite"
    git -c advice.detachedHead=false clone --quiet --depth 1 --branch "$SUITE_TAG" --filter=blob:none --sparse "$SUITE_REPO" "$OUT/suite"
    git -C "$OUT/suite" sparse-checkout set scripts
    [ "$(git -C "$OUT/suite" rev-parse HEAD)" = "$SUITE_COMMIT" ] || die "$SUITE_TAG is not at $SUITE_COMMIT"
fi

(
    umask 077
    openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=localhost \
        -addext subjectAltName=DNS:localhost,IP:127.0.0.1,IP:::1 \
        -keyout "$OUT/tls/key.pem" -out "$OUT/tls/cert.pem" 2>/dev/null
)
chmod 644 "$OUT/tls/cert.pem"

trap cleanup EXIT
trap 'exit 130' INT TERM

"$CONTAINER" rm -f $CONTAINERS >/dev/null 2>&1 || true
"$CONTAINER" run -d --name forseti-conf-mongo -p 127.0.0.1:27017:27017 "$MONGO_IMAGE" >/dev/null
# The four OIDC variables are dummies the server refuses to start without.
"$CONTAINER" run -d --name forseti-conf-server --network host \
    --add-host host.containers.internal:127.0.0.1 \
    -e BASE_URL=http://host.containers.internal:8089 -e BASE_MTLS_URL=http://host.containers.internal:8089 \
    -e MONGODB_HOST=127.0.0.1 -e SPRING_PROFILES_ACTIVE=dev \
    -e OIDC_GOOGLE_CLIENTID=google-client -e OIDC_GOOGLE_SECRET=google-secret \
    -e OIDC_GITLAB_CLIENTID=gitlab-client -e OIDC_GITLAB_SECRET=gitlab-secret \
    -e 'JAVA_EXTRA_ARGS=-Dfintechlabs.devmode=true -Dfintechlabs.startredir=false -Dserver.port=8091' \
    "$SERVER_IMAGE" >/dev/null
"$CONTAINER" run -d --name forseti-conf-nginx --network host \
    -v "$HERE/nginx.conf:/etc/nginx/nginx.conf:ro,z" -v "$OUT/tls:/etc/nginx/tls:ro,z" \
    "$NGINX_IMAGE" >/dev/null

# The server reads FORSETI_DATABASE__URL, the seed FORSETI_DATABASE_URL.
DB="sqlite://$OUT/forseti.db"
FORSETI_DATABASE__URL="$DB" FORSETI_SELF__URL="$ISSUER" "$FORSETI_BIN" >"$OUT/forseti.log" 2>&1 &
FORSETI_PID=$!

wait_for() {
    url=$1
    tries=$2
    i=0
    until CURL_CA_BUNDLE="$OUT/tls/cert.pem" SSL_CERT_FILE="$OUT/tls/cert.pem" curl -sf -o /dev/null "$url"; do
        i=$((i + 1))
        [ "$i" -lt "$tries" ] || die "$url did not answer"
        sleep 1
    done
}
wait_for http://127.0.0.1:3000/healthz 60
FORSETI_DATABASE_URL="$DB" "$SEED_BIN"

wait_for "$ISSUER/.well-known/openid-configuration" 60
# Guix's curl ignores --cacert while CURL_CA_BUNDLE is set, so the bundle goes in by environment.
issuer=$(CURL_CA_BUNDLE="$OUT/tls/cert.pem" SSL_CERT_FILE="$OUT/tls/cert.pem" \
    curl -sf "$ISSUER/.well-known/openid-configuration" | jq -r .issuer)
[ "$issuer" = "$ISSUER" ] || die "discovery says issuer '$issuer', expected $ISSUER"
wait_for "$SUITE_URL/api/server" 240

runner() {
    "$CONTAINER" run --rm --network host \
        -e CONFORMANCE_SERVER="$SUITE_URL/" -e CONFORMANCE_DEV_MODE=1 -e PYTHONPATH=/out/pydeps \
        -v "$OUT/suite/scripts:/suite:z" -v "$HERE:/conf:ro,z" -v "$OUT:/out:z" -w /suite \
        "$PYTHON_IMAGE" "$@"
}
runner pip install --quiet --disable-pip-version-check --root-user-action=ignore \
    --target /out/pydeps -r requirements.txt

failed=
for plan in $PLANS; do
    set -- $(plan_spec "$plan")
    suite_plan=$1
    config=$2
    want=$3
    # The runner fails on an expected entry that does not occur, so each plan gets its own lists.
    for kind in failures skips; do
        jq --arg plan "$plan" '[.[] | select(.plan == $plan)]' "$HERE/expected-$kind.json" \
            >"$OUT/expected/$kind-$plan.json"
    done
    echo "conformance: $plan"
    status=0
    runner python run-test-plan.py --export-dir /out/results --verbose --no-parallel \
        --expected-failures-file "/out/expected/failures-$plan.json" \
        --expected-skips-file "/out/expected/skips-$plan.json" \
        "$suite_plan" "/conf/$config" >"$OUT/$plan.log" 2>&1 || status=$?
    sed -n '/Script complete - results/,$p' "$OUT/$plan.log"
    if [ "$status" -ne 0 ]; then
        echo "conformance: the runner exited $status for $plan" >&2
        failed="$failed $plan"
    elif ! scan "$OUT/$plan.log" "$want"; then
        failed="$failed $plan"
    fi
done

[ -z "$failed" ] || die "not clean:$failed (logs and exports in $OUT)"
echo "conformance: clean ($PLANS)"
