#!/usr/bin/env bash
# Boots what `forseti-config init` writes with deploy/compose in the real images, then drives it.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
CONTAINER=${CONTAINER:-podman}
COMPOSE=${COMPOSE:-podman-compose}
export FORSETI_IMAGE=${FORSETI_IMAGE:-localhost/forseti:setup}
STANDALONE_IMAGE=${STANDALONE_IMAGE:-localhost/forseti:setup-standalone}
KEEP=${KEEP:-0}
# Shell code run in config/ after setup, to see the test fail.
BREAK=${BREAK:-}

DOMAIN=accounts.example.com
EMAIL=user@example.com
PROJECT=${PROJECT:-forseti-boot}
STANDALONE=$PROJECT-standalone
WORK=$(mktemp -d)

# Bounded, because podman-compose waits forever for a dependency that failed to start.
compose() {
    (cd "$WORK" && timeout 120 $COMPOSE -p "$PROJECT" -f compose.yml -f compose.boot.yml "$@" </dev/null)
}

cleanup() {
    status=$?
    if [ "$status" != 0 ]; then
        echo "--- boot test failed, last log lines" >&2
        for name in kratos hydra forseti caddy; do
            echo "--- $name" >&2
            compose logs --tail 40 "$name" >&2 || true
        done
        $CONTAINER logs --tail 40 "$STANDALONE" >&2 || true
    fi
    if [ "$KEEP" = 1 ]; then
        echo "kept: cd $WORK && $COMPOSE -p $PROJECT -f compose.yml -f compose.boot.yml ps" >&2
        exit "$status"
    fi
    $CONTAINER rm -f "$STANDALONE" >/dev/null 2>&1 || true
    compose --profile setup --profile client down -v --remove-orphans >/dev/null 2>&1 || true
    rm -rf "$WORK"
    exit "$status"
}
trap cleanup EXIT

fail() {
    echo "FAIL $*" >&2
    exit 1
}

step() {
    echo "== $* (${SECONDS}s)"
}

# within <seconds> <command...>: retries until the command succeeds.
within() {
    local deadline=$((SECONDS + $1))
    shift
    until "$@" >/dev/null 2>&1; do
        [ "$SECONDS" -lt "$deadline" ] || return 1
        sleep 1
    done
}

make_tls() {
    mkdir "$WORK/tls"
    (
        cd "$WORK/tls"
        openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
            -subj "/CN=boot test CA" -addext "keyUsage=critical,keyCertSign,cRLSign" \
            -keyout ca.key -out ca.pem
        openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
            -subj "/CN=$DOMAIN" -keyout site.key -out site.csr
        printf 'subjectAltName=DNS:%s\nbasicConstraints=critical,CA:FALSE\nauthorityKeyIdentifier=keyid\n' "$DOMAIN" >site.ext
        openssl x509 -req -in site.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 \
            -extfile site.ext -out site.pem
    ) 2>/dev/null
    echo "tls /etc/caddy/site.d/site.pem /etc/caddy/site.d/site.key" >"$WORK/tls/tls.caddy"
}

audit_rows() {
    compose exec -T postgres psql -U postgres -d forseti -tAc \
        "SELECT count(*) FROM audit_events WHERE action = '$1' ${2:-}" | tr -d '[:space:]'
}

has_audit_row() {
    [ "$(audit_rows "$@")" -ge 1 ]
}

# Rootless podman maps the calling user to root in the container.
if [ "$CONTAINER" = podman ] && [ "$(id -u)" != 0 ]; then
    RUN_UID=0 RUN_GID=0
else
    RUN_UID=$(id -u) RUN_GID=$(id -g)
fi

step "files"
cp "$ROOT"/deploy/compose/{compose.yml,Caddyfile,caddy.Dockerfile,init-db.sh} "$WORK"
cp "$HERE/compose.boot.yml" "$HERE/client.py" "$WORK"
mkdir -p "$WORK"/config/{kratos,hydra,forseti} "$WORK/data/forseti"
make_tls
sed -e "s/^FORSETI_DOMAIN=.*/&$DOMAIN/" \
    -e "s/^ADMIN_EMAIL=.*/&admin@example.com/" \
    -e "s|^SMTP_URI=.*|&smtp://mail:1025/?disable_starttls=true|" \
    -e "s/^RUN_UID=.*/&$RUN_UID/" \
    -e "s/^RUN_GID=.*/&$RUN_GID/" \
    -e "s/^\([A-Z]*_*[A-Z]*_PASSWORD\)=.*/\1=$(openssl rand -hex 24)/" \
    "$ROOT/deploy/compose/.env.example" >"$WORK/.env"

step "setup"
# podman-compose needs the profile named, and exits 0 without it.
compose --profile setup run --rm setup
[ -s "$WORK/config/forseti/config.toml" ] || fail "setup wrote no config.toml"
compose --profile setup run --rm setup check --strict || fail "check --strict on what init wrote"
if [ -n "$BREAK" ]; then
    (cd "$WORK/config" && eval "$BREAK")
fi

step "caddy image"
export CADDY_IMAGE=${CADDY_IMAGE:-localhost/forseti-boot-caddy}
$CONTAINER image inspect "$CADDY_IMAGE" >/dev/null 2>&1 ||
    $CONTAINER build -q -t "$CADDY_IMAGE" -f "$WORK/caddy.Dockerfile" "$WORK"

step "up"
compose up -d mail caddy || fail "the stack didn't come up"
within 90 compose exec -T forseti forseti healthcheck || fail "the stack isn't healthy"
compose exec -T forseti forseti healthcheck

step "sign up, sign in, change the password"
compose --profile client run --rm client "$EMAIL"

step "audit rows"
for action in identity.created auth.login; do
    within 10 has_audit_row "$action" || fail "no $action audit row"
    echo "ok   $action"
done
within 10 has_audit_row password.changed "AND metadata LIKE '%kratos_session_id\":\"%'" ||
    fail "no password.changed audit row with a session id"
echo "ok   password.changed, with the session id"

step "healthcheck without Kratos"
compose stop kratos >/dev/null 2>&1
if out=$(compose exec -T forseti forseti healthcheck 2>&1); then
    fail "healthcheck passes without Kratos"
fi
grep -q "Kratos" <<<"$out" || fail "healthcheck doesn't name Kratos: $out"
echo "ok   $out"

step "standalone"
mkdir -p "$WORK/standalone/data"
user=(--user "$RUN_UID:$RUN_GID")
$CONTAINER run --rm "${user[@]}" -v "$WORK/standalone:/out" --entrypoint forseti-config "$STANDALONE_IMAGE" \
    init --standalone --forseti-url=http://localhost:3000 --listen=0.0.0.0:3000 \
    --smtp-uri="smtp://mail:1025/?disable_starttls=true" --admin-email=admin@example.com \
    --forseti-out=/out/config.toml
$CONTAINER run -d --name "$STANDALONE" "${user[@]}" -v "$WORK/standalone/config.toml:/app/config.toml:ro" \
    -v "$WORK/standalone/data:/app/data" "$STANDALONE_IMAGE" >/dev/null
within 60 $CONTAINER exec "$STANDALONE" forseti healthcheck || fail "the standalone build isn't healthy"
$CONTAINER run --rm --network "container:$STANDALONE" -e FORSETI_URL=http://localhost:3000 \
    -v "$HERE/client.py:/client.py:ro" python:3.13-alpine python3 /client.py standalone

step "passed"
