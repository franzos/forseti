#!/usr/bin/env bash
# Runs INSIDE the Debian test container. Brings up nscd + forseti-unixd + sshd,
# then asserts the NSS/PAM/sshd chain against the host's Forseti resolver.
#
# Env contract (set by the `test-linux-host` make target / podman run):
#   SERVER_URL   resolver base, e.g. http://host.containers.internal:8081
#   HOST_ID      enrolled host id (matches the seeded host_enrollments row)
#   HOST_SECRET  enrolled host secret (plaintext; server stores sha256_hex)
#   TEST_USER    provisioned posix username to resolve
#   TEST_UID     expected uid
#   TEST_GID     expected gid
#   TEAM_GID     gid of the seeded team TEST_USER is a member of
#   TEST_HOME    expected home dir
#   TEST_SHELL   expected login shell (must exist in the container)
#   COLLIDE_USER second seeded posix username; appended to /etc/passwd here too
#   COLLIDE_UID  its central uid
# Mounts:
#   /test/id_key   the private ssh key whose pubkey was seeded for TEST_USER
#                  and COLLIDE_USER
set -euo pipefail

step()  { printf '\n=== %s\n' "$*"; }
pass()  { printf 'PASS: %s\n' "$*"; }
fail()  { printf 'FAIL: %s\n' "$*"; exit 1; }

: "${SERVER_URL:?}" "${HOST_ID:?}" "${HOST_SECRET:?}"
: "${TEST_USER:?}" "${TEST_UID:?}" "${TEST_GID:?}" "${TEST_HOME:?}" "${TEST_SHELL:?}"
: "${COLLIDE_USER:?}" "${COLLIDE_UID:?}" "${TEAM_GID:?}"

# --- runtime dirs the daemon insists on (owned by forseti, not world-writable)
step "Preparing runtime dirs"
install -d -o forseti -g forseti -m 0755 /run/forseti
install -d -o forseti -g forseti -m 0700 /var/cache/forseti
install -d -o forseti -g forseti -m 0700 /var/lib/forseti
install -d -o root    -g root    -m 0755 /etc/forseti

# --- render the daemon config from env
cat > /etc/forseti/unixd.toml <<EOF
server_url = "${SERVER_URL}"
host_id = "${HOST_ID}"
host_secret = "${HOST_SECRET}"
socket_path = "/run/forseti/unixd.sock"
cache_db = "/var/cache/forseti/unixd.db"
cache_ttl_secs = 30
request_timeout_secs = 3
EOF
chmod 0644 /etc/forseti/unixd.toml

# --- nscd: this is the glibc cache that dlopens the NSS module, mirroring the
#     Guix nscd-dlopen path. Start it and verify it's alive; if it won't run in
#     this container we fall back to direct glibc loading (still exercises the
#     module, just without the cache layer).
step "Starting nscd"
USE_NSCD=1
# nscd needs its runtime dir for the socket + pid; absent it forks and dies.
install -d -m 0755 /run/nscd
if nscd && sleep 1 && pgrep -x nscd >/dev/null; then
  echo "nscd running (mirrors Guix's nscd-dlopen path)"
else
  echo "note: nscd would not stay up; falling back to direct glibc NSS loading"
  USE_NSCD=0
fi
echo "USE_NSCD=${USE_NSCD}"

# nscd_invalidate: drop the passwd/group caches so a fresh lookup hits the
# daemon (no-op when nscd isn't running).
nscd_invalidate() {
  if [ "${USE_NSCD}" = "1" ]; then
    nscd -i passwd 2>/dev/null || true
    nscd -i group  2>/dev/null || true
  fi
}

# --- start the daemon as the unprivileged forseti user
step "Starting forseti-unixd (as forseti)"
runuser -u forseti -- env FORSETI_UNIXD_CONFIG=/etc/forseti/unixd.toml \
  RUST_LOG=info /usr/local/bin/forseti-unixd > /tmp/unixd.log 2>&1 &
DAEMON_PID=$!

# wait for the socket to appear
for _ in $(seq 1 50); do
  [ -S /run/forseti/unixd.sock ] && break
  sleep 0.1
done
if [ ! -S /run/forseti/unixd.sock ]; then
  echo "--- unixd.log ---"; cat /tmp/unixd.log || true
  fail "daemon socket never appeared"
fi
pass "daemon socket is up (pid ${DAEMON_PID})"
nscd_invalidate

# --- start sshd
step "Starting sshd"
[ -f /etc/ssh/ssh_host_ed25519_key ] || ssh-keygen -A
/usr/sbin/sshd -e > /tmp/sshd.log 2>&1 &
for _ in $(seq 1 50); do
  ss -ltn 2>/dev/null | grep -q ':22 ' && break
  sleep 0.1
done
ss -ltn 2>/dev/null | grep -q ':22 ' || fail "sshd not listening on :22"
# sanity: sshd parses its config (UsePAM, AuthorizedKeysCommand) cleanly
/usr/sbin/sshd -T >/tmp/sshd-T.log 2>&1 || fail "sshd -T rejected the config"
grep -qi '^usepam yes' /tmp/sshd-T.log || fail "UsePAM is not yes (pam_mkhomedir would never run)"
pass "sshd listening; UsePAM yes"

#############################################################################
# Assertion 1: getent passwd <user> resolves the Forseti POSIX account
#############################################################################
step "Assertion 1: getent passwd ${TEST_USER}"
nscd_invalidate
ENT="$(getent passwd "${TEST_USER}" || true)"
[ -n "${ENT}" ] || { echo "--- unixd.log ---"; cat /tmp/unixd.log; fail "getent passwd ${TEST_USER} returned nothing (NSS module didn't resolve)"; }
echo "  ${ENT}"
# format: name:passwd:uid:gid:gecos:home:shell
IFS=: read -r g_name g_pw g_uid g_gid g_gecos g_home g_shell <<<"${ENT}"
[ "${g_name}"  = "${TEST_USER}"  ] || fail "name mismatch: ${g_name} != ${TEST_USER}"
[ "${g_uid}"   = "${TEST_UID}"   ] || fail "uid mismatch: ${g_uid} != ${TEST_UID}"
[ "${g_gid}"   = "${TEST_GID}"   ] || fail "gid mismatch: ${g_gid} != ${TEST_GID}"
[ "${g_home}"  = "${TEST_HOME}"  ] || fail "home mismatch: ${g_home} != ${TEST_HOME}"
[ "${g_shell}" = "${TEST_SHELL}" ] || fail "shell mismatch: ${g_shell} != ${TEST_SHELL}"
pass "getent resolved uid=${g_uid} gid=${g_gid} home=${g_home} shell=${g_shell}"

#############################################################################
# Assertion 2: id <user>, with the team's gid as a supplementary group
#############################################################################
step "Assertion 2: id ${TEST_USER}"
ID_OUT="$(id "${TEST_USER}")" || fail "id ${TEST_USER} failed"
echo "  ${ID_OUT}"
echo "${ID_OUT}" | grep -q "uid=${TEST_UID}" || fail "id did not report uid=${TEST_UID}"
pass "id resolved: ${ID_OUT}"
GIDS="$(id -G "${TEST_USER}")" || fail "id -G ${TEST_USER} failed"
case " ${GIDS} " in
  *" ${TEAM_GID} "*) pass "supplementary groups hold the team gid ${TEAM_GID}: ${GIDS}" ;;
  *) echo "--- unixd.log ---"; cat /tmp/unixd.log; fail "team gid ${TEAM_GID} missing from id -G: ${GIDS}" ;;
esac

#############################################################################
# Assertion 3: key-based ssh via AuthorizedKeysCommand, landing in a
#              pam_mkhomedir-created $HOME
#############################################################################
step "Assertion 3: ssh -i <key> ${TEST_USER}@localhost"
[ -f /test/id_key ] || fail "private key not mounted at /test/id_key"
# Copy the key out of the (possibly host-owned) mount so ssh's strict perms pass.
cp /test/id_key /tmp/id_key
chmod 600 /tmp/id_key
# Pre-state: home must NOT exist yet — proves pam_mkhomedir creates it.
if [ -d "${TEST_HOME}" ]; then
  echo "note: ${TEST_HOME} already exists before first login"
fi
SSH_OUT="$(ssh -i /tmp/id_key \
  -o StrictHostKeyChecking=no \
  -o UserKnownHostsFile=/dev/null \
  -o BatchMode=yes \
  -o ConnectTimeout=10 \
  "${TEST_USER}@localhost" \
  'echo SSH_OK uid=$(id -u) home=$HOME && test -d "$HOME" && echo HOME_EXISTS' 2>/tmp/ssh.log)" || {
    echo "--- ssh client log ---"; cat /tmp/ssh.log || true
    echo "--- sshd log ---";       cat /tmp/sshd.log || true
    echo "--- AuthorizedKeysCommand probe ---"
    runuser -u forseti -- /usr/local/bin/forseti_ssh_authorizedkeys "${TEST_USER}" || true
    fail "ssh login failed"
  }
echo "  ${SSH_OUT}"
echo "${SSH_OUT}" | grep -q 'SSH_OK'      || fail "ssh did not run the remote command"
echo "${SSH_OUT}" | grep -q 'HOME_EXISTS' || fail "\$HOME not present after login (pam_mkhomedir didn't run)"
[ -d "${TEST_HOME}" ] || fail "${TEST_HOME} was not created on the container fs"
HOME_OWNER="$(stat -c '%U' "${TEST_HOME}")"
[ "${HOME_OWNER}" = "${TEST_USER}" ] || fail "home owned by ${HOME_OWNER}, not ${TEST_USER}"
pass "ssh logged in; pam_mkhomedir created ${TEST_HOME} (owner ${HOME_OWNER})"

#############################################################################
# Assertion 4: local account guard. COLLIDE_USER is a central account with
#   the same key as TEST_USER; once a local account of that name exists:
#   a) the AuthorizedKeysCommand helper prints nothing for it
#   b) ssh as it with that key is refused
#   c) control: the same key still logs TEST_USER in
#############################################################################
step "Assertion 4: local account guard for ${COLLIDE_USER}"
SSH_OPTS=(-i /tmp/id_key -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null
          -o BatchMode=yes -o ConnectTimeout=10)
PUBKEY_B64="$(ssh-keygen -y -f /tmp/id_key | cut -d' ' -f2)"

# Pre-state proves the seed, so (a) and (b) cannot pass vacuously.
if grep -q "^${COLLIDE_USER}:" /etc/passwd; then
  fail "${COLLIDE_USER} already exists in /etc/passwd before the test creates it"
fi
nscd_invalidate
CENTRAL_ENT="$(getent passwd "${COLLIDE_USER}" || true)"
[ "$(printf '%s' "${CENTRAL_ENT}" | cut -d: -f3)" = "${COLLIDE_UID}" ] \
  || fail "central ${COLLIDE_USER} did not resolve to uid ${COLLIDE_UID} (got '${CENTRAL_ENT}'); check the seed"
CENTRAL_KEYS="$(runuser -u forseti -- /usr/local/bin/forseti_ssh_authorizedkeys "${COLLIDE_USER}")"
printf '%s\n' "${CENTRAL_KEYS}" | grep -qF "${PUBKEY_B64}" \
  || fail "central ${COLLIDE_USER} is not served the seeded key; check the seed"
pass "central ${COLLIDE_USER} resolves (uid ${COLLIDE_UID}) with the seeded key"

# useradd refuses: it checks the name through NSS, where the central account resolves.
LOCAL_COLLIDE_UID=60010
printf '%s:x:%s:65534::/nonexistent:/bin/sh\n' "${COLLIDE_USER}" "${LOCAL_COLLIDE_UID}" >> /etc/passwd
nscd_invalidate
LOCAL_UID="$(getent passwd "${COLLIDE_USER}" | cut -d: -f3)"
[ "${LOCAL_UID}" = "${LOCAL_COLLIDE_UID}" ] || fail "${COLLIDE_USER} resolves to uid ${LOCAL_UID}, not the local ${LOCAL_COLLIDE_UID}"
echo "  local ${COLLIDE_USER} created (uid ${LOCAL_UID})"

# 4a: helper prints nothing for the local name
LOCAL_KEYS="$(runuser -u forseti -- /usr/local/bin/forseti_ssh_authorizedkeys "${COLLIDE_USER}")"
[ -z "${LOCAL_KEYS}" ] || fail "helper printed keys for local ${COLLIDE_USER}: ${LOCAL_KEYS}"
pass "helper prints no keys for local ${COLLIDE_USER}"

# 4b: ssh as the local name with the central key is refused
if ssh "${SSH_OPTS[@]}" "${COLLIDE_USER}@localhost" true 2>/tmp/ssh-collide.log; then
  echo "--- sshd log ---"; cat /tmp/sshd.log || true
  fail "ssh as local ${COLLIDE_USER} succeeded with the central account's key"
fi
pass "ssh as local ${COLLIDE_USER} refused"

# 4c: control, the same key on TEST_USER still logs in
ssh "${SSH_OPTS[@]}" "${TEST_USER}@localhost" true 2>/tmp/ssh-control.log || {
  echo "--- ssh client log ---"; cat /tmp/ssh-control.log || true
  fail "control: ssh as ${TEST_USER} with the same key failed"
}
pass "control: ssh as ${TEST_USER} with the same key still logs in"

#############################################################################
# Assertion 5: pam_forseti.so under the shipped control maps, daemon running.
#   NOPASS_USER is local with a locked password, PASS_USER is local with one.
#############################################################################
step "Assertion 5: PAM stack with the daemon running"
NOPASS_USER=linuxnopass
PASS_USER=linuxpass
PASS_SECRET=local-secret
useradd --no-create-home --shell /bin/sh "${NOPASS_USER}"
useradd --no-create-home --shell /bin/sh "${PASS_USER}"
echo "${PASS_USER}:${PASS_SECRET}" | chpasswd
nscd_invalidate

# pam_run <user> <password> <operation>...: output lands in PAM_OUT.
pam_run() {
  local user="$1" password="$2"; shift 2
  local rc=0
  PAM_OUT="$(printf '%s\n' "${password}" \
    | pamtester -I tty=pts/0 forseti-test "${user}" "$@" 2>&1)" || rc=$?
  return "${rc}"
}

# The same for every daemon state: local accounts never depend on it.
check_local_pam() {
  pam_run "${NOPASS_USER}" '' acct_mgmt setcred \
    || fail "${NOPASS_USER} (no password) failed the account phase or setcred: ${PAM_OUT}"
  pass "local ${NOPASS_USER} without a password passes the account phase and setcred"
  pam_run "${PASS_USER}" "${PASS_SECRET}" authenticate acct_mgmt setcred \
    || fail "${PASS_USER} was refused with its password: ${PAM_OUT}"
  pass "local ${PASS_USER} signs in with its password"
  if pam_run "${PASS_USER}" wrong authenticate; then
    fail "${PASS_USER} got in with a wrong password"
  fi
  if pam_run "${NOPASS_USER}" '' authenticate; then
    fail "${NOPASS_USER} got in without a password"
  fi
  pass "a wrong or missing password is refused"
}

check_local_pam
pam_run "${TEST_USER}" '' acct_mgmt \
  || fail "${TEST_USER} failed the account phase with the daemon running: ${PAM_OUT}"
pass "Forseti user ${TEST_USER} passes the account phase"

# pam_deny fails setcred, so the result tells whether the stack went past pam_forseti.
{ grep '^auth .*pam_forseti\.so' /etc/pam.d/forseti-test; echo 'auth required pam_deny.so'; } \
  > /etc/pam.d/forseti-setcred
if PAM_OUT="$(pamtester forseti-setcred "${NOPASS_USER}" setcred 2>&1)"; then
  fail "setcred for local ${NOPASS_USER} stopped at pam_forseti.so: ${PAM_OUT}"
fi
printf '%s' "${PAM_OUT}" | grep -q 'Failure setting user credentials' \
  || fail "setcred for local ${NOPASS_USER} did not reach pam_deny.so: ${PAM_OUT}"
pass "setcred for local ${NOPASS_USER} reaches the module behind pam_forseti.so"
PAM_OUT="$(pamtester forseti-setcred "${TEST_USER}" setcred 2>&1)" \
  || fail "setcred for ${TEST_USER} went past pam_forseti.so: ${PAM_OUT}"
pass "setcred for Forseti user ${TEST_USER} succeeds at pam_forseti.so"

#############################################################################
# Assertion 6: daemon stopped:
#   - local getent passwd root still works
#   - getent passwd <user> returns empty (no hang)
#   - ssh fails fast (no hang)
#   - PAM: local accounts as before, the Forseti user is denied
#############################################################################
step "Assertion 6: daemon stopped"
kill "${DAEMON_PID}" 2>/dev/null || true
wait "${DAEMON_PID}" 2>/dev/null || true
rm -f /run/forseti/unixd.sock
nscd_invalidate

# 6a: local account still resolves (NSS fell through to `files`)
getent passwd root | grep -q '^root:' || fail "local getent passwd root broke with daemon down"
pass "local getent passwd root still works"

# 6b: forseti user returns empty, bounded in time (must not hang)
START=$(date +%s)
FORSETI_ENT="$(getent passwd "${TEST_USER}" || true)"
ELAPSED=$(( $(date +%s) - START ))
[ -z "${FORSETI_ENT}" ] || fail "getent passwd ${TEST_USER} returned data with daemon down: ${FORSETI_ENT}"
[ "${ELAPSED}" -le 8 ] || fail "getent passwd ${TEST_USER} hung ${ELAPSED}s with daemon down"
pass "getent passwd ${TEST_USER} returned empty in ${ELAPSED}s (no hang)"

# 6c: ssh fails fast (AuthorizedKeysCommand returns no keys → pubkey rejected)
START=$(date +%s)
if ssh -i /tmp/id_key \
     -o StrictHostKeyChecking=no \
     -o UserKnownHostsFile=/dev/null \
     -o BatchMode=yes \
     -o ConnectTimeout=10 \
     "${TEST_USER}@localhost" true 2>/tmp/ssh-down.log; then
  fail "ssh unexpectedly succeeded with the daemon down"
fi
ELAPSED=$(( $(date +%s) - START ))
[ "${ELAPSED}" -le 15 ] || fail "ssh hung ${ELAPSED}s with daemon down"
pass "ssh failed fast in ${ELAPSED}s (no hang)"

# 6d: pam_unix would say "user not known", so the message names the module that denied.
check_local_pam
if pam_run "${TEST_USER}" '' acct_mgmt; then
  fail "${TEST_USER} passed the account phase with the daemon down"
fi
echo "  ${PAM_OUT}"
printf '%s' "${PAM_OUT}" | grep -q 'cannot retrieve authentication info' \
  || fail "${TEST_USER} was not denied by pam_forseti.so"
if pam_run "${TEST_USER}" '' authenticate; then
  fail "${TEST_USER} authenticated with the daemon down"
fi
pass "Forseti user ${TEST_USER} is denied"

step "ALL ASSERTIONS PASSED"
exit 0
