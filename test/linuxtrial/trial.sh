#!/usr/bin/env bash
# Linux trial: install and run the fhirctl gateway as an admin does, on a
# throwaway Linux machine with systemd. It creates users, groups, sudo rules
# and files under /etc and /var/lib, so run it only on a machine you throw
# away afterwards, such as a CI runner.
#
# Usage, as root:  trial.sh FHIRCTL_BINARY UPSTREAM_HELPER ADMIN_USER
#
# Every step prints PASS or FAIL with its evidence and the run goes on after a
# failure. The last line counts them, and the exit status is 1 if any failed.
set -u
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 2; }
SRC_BIN=$1 HELPER=$2 ADMIN=$3

PASS_PHRASE='trial passphrase, long enough'
BIN=/usr/libexec/fhirctl/fhirctl
LAUNCH=/usr/libexec/fhirctl/fhirctl-launch
ETC=/etc/fhirctl
STATE=/var/lib/fhirctl
STORE=/var/lib/fhirctl-store
KEYS=/root/fhirctl-admin
PKEYS=/var/lib/fhirctl-trial-keys
UP=/var/lib/fhirctl-trial-upstream
RESULTS=${RESULTS:-/tmp/linuxtrial-results.txt}
: >"$RESULTS"
FAILS=0

pass() { echo "PASS $1" | tee -a "$RESULTS"; }
fail() { echo "FAIL $1" | tee -a "$RESULTS"; shift; printf '      %s\n' "$@"; FAILS=$((FAILS + 1)); }
signed() { printf '%s\n' "$PASS_PHRASE" | "$@" --passphrase-fd 0; }

# One MCP session as OS user $1 through the socket bridge: initialize, then
# read Patient p1. Prints the tools/call answer.
session() {
  printf '%s\n' \
    '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}' \
    '{"jsonrpc":"2.0","method":"notifications/initialized"}' \
    '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"fhir_read","arguments":{"resourceType":"Patient","id":"p1"}}}' |
    sudo -n -u "$1" env -i PATH=/usr/bin:/bin "${@:2}" 2>&1 | tail -n 1
}
socket_session() { session "$1" "$BIN" gateway bridge; }

echo "== 0. Machine"
uname -a; ls -ld /opt /usr/libexec; . /etc/os-release; echo "$PRETTY_NAME"; systemctl --version | head -1; sudo --version | head -1; ls -ld /usr/local/bin /etc/sudoers.d; id "$ADMIN"

echo "== 1. Users, groups, binary, layout"
for u in fhgw-gw fhgw-agent fhgw-other fhgw-binder fhgw-rev; do
  id "$u" >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin "$u"
done
passwd -l fhgw-gw >/dev/null
groupadd -f fhirctl-binders; groupadd -f fhirctl-revokers
usermod -aG fhirctl-binders fhgw-binder; usermod -aG fhirctl-binders fhgw-gw
usermod -aG fhirctl-revokers fhgw-rev; usermod -aG fhirctl-revokers fhgw-gw
install -d -o root -g root -m 0755 "$ETC" /usr/libexec/fhirctl
install -o root -g root -m 0755 "$SRC_BIN" "$BIN"
# Findings from the first run on a stock runner, fixed here as an admin would:
# the admin user joins both inbox groups, and /etc/sudoers.d (0750 on Ubuntu)
# opens to 0755 so the gateway user can list it.
usermod -aG fhirctl-binders,fhirctl-revokers "$ADMIN"
chmod 0755 /etc/sudoers.d
install -d -o fhgw-gw -g fhgw-gw -m 0711 "$STATE" "$STATE/inbox"
install -d -o fhgw-gw -g fhirctl-binders -m 3770 "$STATE/inbox/bindings"
install -d -o fhgw-gw -g fhirctl-revokers -m 3770 "$STATE/inbox/revoke"
install -d -o fhgw-gw -g fhgw-gw -m 0700 "$STATE/inbox/rejected" "$STATE/bindings" "$STATE/revoke-store" "$STATE/log" "$STORE"
install -d -o fhgw-gw -g fhirctl-binders -m 0750 "$STATE/inbox/outcome-bindings"
install -d -o fhgw-gw -g fhirctl-revokers -m 0750 "$STATE/inbox/outcome-revoke"
install -d -m 0755 "$PKEYS"
install -d -m 0711 "$UP"

echo "== 2. Upstream (test FHIR server with TLS and a token) and keys"
"$HELPER" serve "$UP" >"$UP/serve.log" 2>&1 &
UP_PID=$!
for _ in $(seq 100); do [ -s "$UP/url" ] && break; sleep 0.1; done
BASE=$(cat "$UP/url")
echo "upstream $BASE"
"$HELPER" keys "$ETC"
printf 'trial-upstream-token\n' >"$ETC/upstream.token"
install -o root -g root -m 0644 "$UP/ca.pem" "$ETC/upstream-ca.pem"
for f in upstream.token audit.key hmac.key; do chown fhgw-gw:fhgw-gw "$ETC/$f"; chmod 0600 "$ETC/$f"; done
chmod 0644 "$ETC/audit.pub"

echo "== 3. Deployment: init, person keys, policy, attestation"
rm -rf "$KEYS"
signed "$BIN" gateway init --deployment linux-trial --dir "$KEYS" >/dev/null
install -o root -g root -m 0644 "$KEYS/gateway.json" "$ETC/gateway.json"
for p in binder-1:fhgw-binder rev-1:fhgw-rev; do
  id=${p%%:*} user=${p##*:}
  signed "$BIN" gateway keygen --person "$id" --out "$PKEYS/$id.key" >/dev/null
  chown "$user" "$PKEYS/$id.key"; chmod 0600 "$PKEYS/$id.key"
done
# bind keeps a copy of what it signed. The binder is a system user with no
# home folder, so it gets a keep folder of its own (first run: mkdir of its
# home was refused). The admin signs lifts as the admin user, who is in the
# revokers group (first run: a lift written by root was refused, not-member).
install -d -o fhgw-binder -m 0700 "$PKEYS/keep-binder"
install -o "$ADMIN" -m 0600 "$KEYS/admin.key" "$PKEYS/admin.key"
kj() { jq -c --arg id "$1" '{($id): {keys: [{key_id: .key_id, public_key: .public_key}]}}' "$PKEYS/$1.key"; }
jq -n --argjson b "$(kj binder-1)" --argjson r "$(kj rev-1)" '{
  format: "fhirctl.policy.v1", serial: 1, not_after: "2099-01-01T00:00:00Z",
  persons: ($b + $r + {"clinician-z": {}}),
  agents: {"agent-1": {transport: "stdio", persons: ["binder-1", "clinician-z"], binders: ["binder-1"],
    revokers: ["rev-1"], read: {Patient: {fields: ["gender"], search: ["_id"]}}, limits: {max_per_call: 10}}}}' >"$ETC/policy.json"
signed "$BIN" policy sign "$ETC/policy.json" --config "$ETC/gateway.json" --key "$KEYS/admin.key" >/dev/null
signed "$BIN" gateway attest --config "$ETC/gateway.json" --key "$KEYS/admin.key" --upstream "$BASE" \
  --basis synthetic --expires 30d --out "$ETC/attestation.json" >/dev/null
chmod 0644 "$ETC"/policy.json* "$ETC/attestation.json"

# host.json for launcher $1 (socket or sudo).
write_host() {
  local spki; spki=$(cat "$UP/spki")
  jq -n --arg l "$1" --arg base "$BASE" --arg spki "$spki" --arg upkey "$UP/server.key" --arg admin "$ADMIN" --arg launch "$LAUNCH" \
    --arg etc "$ETC" --arg state "$STATE" --arg store "$STORE" '{
    format: "fhirctl.gateway-host.v1", agent_user: "fhgw-agent", gateway_user: "fhgw-gw", admin_user: $admin,
    launcher: $l, host_check_file: ($etc + "/host-check.json"),
    upstream: {reach: "authenticated", base_url: $base,
      tls: {spki_sha256: [$spki], credential_file: ($etc + "/upstream.token"), local_key_files: [$upkey]}},
    state_dir: $state, policy_file: ($etc + "/policy.json"), attestation_file: ($etc + "/attestation.json"),
    log: {file: ($state + "/log/gateway.log"), second_store: ($store + "/second.jsonl"),
      audit_key: ($etc + "/audit.key"), hmac_key: ($etc + "/hmac.key")}}
    + (if $l == "sudo" then {launcher_path: $launch} else {} end)' >"$ETC/host.json"
  chmod 0644 "$ETC/host.json"
}
write_host socket

echo "== 4. gateway install as root (socket launcher)"
out=$(signed "$BIN" gateway install --config "$ETC/gateway.json" --host "$ETC/host.json" --key "$KEYS/admin.key" 2>&1); rc=$?
echo "$out"
if [ $rc = 0 ]; then pass "install (socket launcher) on a stock runner"; else fail "install (socket launcher) exit $rc" "$(grep FAIL <<<"$out")"; fi

echo "== 5. systemd units"
for u in gateway inboxd; do
  sed -e "s#@FHIRCTL@#$BIN#g" -e "s#@GATEWAY_USER@#fhgw-gw#g" "$(dirname "$0")/../../deploy/systemd/fhirctl-$u.service" \
    >"/etc/systemd/system/fhirctl-$u.service"
done
systemctl daemon-reload
systemctl start fhirctl-inboxd; sleep 2; systemctl start fhirctl-gateway; sleep 2
a=$(systemctl is-active fhirctl-inboxd fhirctl-gateway | tr '\n' ' ')
if [ "$a" = "active active " ]; then pass "systemd runs inboxd and the gateway"; else
  fail "systemd: $a" "$(journalctl -u fhirctl-inboxd -u fhirctl-gateway --no-pager -n 40)"; fi

echo "== 6. Socket sessions as the agent user"
ans=$(socket_session fhgw-agent)
if grep -q 'This agent has no active binding' <<<"$ans"; then pass "unbound call refused"; else fail "unbound call" "$ans"; fi
out=$(printf '%s\n' "$PASS_PHRASE" | sudo -n -u fhgw-binder "$BIN" gateway bind --agent agent-1 --os-user fhgw-agent --patients p1 --expires 1h --keep "$PKEYS/keep-binder" \
  --config "$ETC/gateway.json" --policy "$ETC/policy.json" --key "$PKEYS/binder-1.key" --state "$STATE" --passphrase-fd 0 2>&1)
echo "$out"
sleep 1
ans=$(socket_session fhgw-agent)
if grep -q female <<<"$ans" && ! grep -q 1970 <<<"$ans" && ! grep -q '"isError":true' <<<"$ans"; then
  pass "bound read returns gender only"; else fail "bound read" "$ans" "$(journalctl -u fhirctl-gateway --no-pager -n 20)"; fi

echo "== 7. Another OS user"
ans=$(socket_session fhgw-other)
if grep -q 'not an agent of this gateway' <<<"$ans" && ! grep -q female <<<"$ans"; then
  pass "fhgw-other refused by a running gateway: ${ans:0:160}"; else fail "fhgw-other" "$ans"; fi

echo "== 8. Revoke and lift"
out=$(printf '%s\n' "$PASS_PHRASE" | sudo -n -u fhgw-rev "$BIN" gateway revoke agent-1 \
  --config "$ETC/gateway.json" --policy "$ETC/policy.json" --key "$PKEYS/rev-1.key" --state "$STATE" --passphrase-fd 0 2>&1)
echo "$out"; sleep 1
ans=$(socket_session fhgw-agent)
if grep -q 'Access revoked' <<<"$ans"; then pass "revoke refuses the next call"; else fail "read after revoke" "$ans"; fi
hash=$(head -1 <<<"$out" | sed -n 's/^Signed revoke entry \(.*\)\.$/\1/p')
out=$(printf '%s\n' "$PASS_PHRASE" | sudo -n -u "$ADMIN" "$BIN" gateway revoke --lift "$hash" --config "$ETC/gateway.json" \
  --policy "$ETC/policy.json" --key "$PKEYS/admin.key" --state "$STATE" --passphrase-fd 0 2>&1); echo "$out"; sleep 1
ans=$(socket_session fhgw-agent)
if grep -q female <<<"$ans"; then pass "lift restores reads"; else fail "after lift" "$ans" "$out"; fi

echo "== 9. Stop inboxd: next call refused within 2 seconds"
systemctl stop fhirctl-inboxd
t0=$(date +%s%N); ans=$(socket_session fhgw-agent); t1=$(date +%s%N)
ms=$(((t1 - t0) / 1000000))
if grep -q -e 'could not record this call' -e 'inbox service is not running' <<<"$ans" && [ $ms -le 2000 ]; then pass "inboxd stopped: refused in ${ms} ms"; else fail "inboxd stopped (${ms} ms)" "$ans"; fi
systemctl start fhirctl-inboxd; sleep 2

echo "== 9b. inboxd stopped with SIGSTOP"
IPID=$(systemctl show -p MainPID --value fhirctl-inboxd)
out=$(sudo -n -u fhgw-agent kill -STOP "$IPID" 2>&1); rc=$?
if [ $rc != 0 ] && grep -qi 'not permitted' <<<"$out"; then pass "the agent cannot signal inboxd: $out"; else fail "agent signalled inboxd (exit $rc)" "$out"; fi
kill -STOP "$IPID"
t0=$(date +%s%N); ans=$(socket_session fhgw-agent); t1=$(date +%s%N); ms=$(((t1 - t0) / 1000000))
if [ -n "$ans" ] && ! grep -q female <<<"$ans" && [ $ms -le 2000 ]; then pass "inboxd stopped: call refused in ${ms} ms: ${ans:0:120}"; else fail "inboxd stopped (${ms} ms)" "$ans"; fi
out=$(printf '%s\n' "$PASS_PHRASE" | sudo -n -u fhgw-rev "$BIN" gateway revoke agent-1 --wait 3s \
  --config "$ETC/gateway.json" --policy "$ETC/policy.json" --key "$PKEYS/rev-1.key" --state "$STATE" --passphrase-fd 0 2>&1); rc=$?
echo "$out"
if [ $rc = 3 ]; then pass "revoke while inboxd is stopped exits 3: $(tail -1 <<<"$out")"; else fail "revoke while inboxd stopped exit $rc" "$out"; fi
kill -CONT "$IPID"
ok=""; for _ in $(seq 50); do ans=$(socket_session fhgw-agent); grep -q 'Access revoked' <<<"$ans" && { ok=1; break; }; sleep 0.2; done
if [ -n "$ok" ]; then pass "after SIGCONT the revoke is copied and applied"; else fail "after SIGCONT" "$ans"; fi
hash=$(head -1 <<<"$out" | sed -n 's/^Signed revoke entry \(.*\)\.$/\1/p')
printf '%s\n' "$PASS_PHRASE" | sudo -n -u "$ADMIN" "$BIN" gateway revoke --lift "$hash" --config "$ETC/gateway.json" \
  --policy "$ETC/policy.json" --key "$PKEYS/admin.key" --state "$STATE" --passphrase-fd 0 >/dev/null 2>&1; sleep 1
ans=$(socket_session fhgw-agent)
if grep -q female <<<"$ans"; then pass "lift after the SIGSTOP test restores reads"; else fail "lift after SIGSTOP test" "$ans"; fi

echo "== 10. Failed start check: exit 78, no restart loop"
systemctl stop fhirctl-gateway
chmod 0644 "$ETC/audit.key"
systemctl reset-failed fhirctl-gateway 2>/dev/null
systemctl start fhirctl-gateway; sleep 5
st=$(systemctl show fhirctl-gateway -p ExecMainStatus -p NRestarts -p ActiveState | tr '\n' ' ')
echo "$st"
if grep -q 'ExecMainStatus=78' <<<"$st" && grep -q 'NRestarts=0' <<<"$st"; then pass "start check failure: exit 78, NRestarts 0"; else
  fail "start check failure: $st" "$(journalctl -u fhirctl-gateway --no-pager -n 15)"; fi
chmod 0600 "$ETC/audit.key"; systemctl reset-failed fhirctl-gateway; systemctl start fhirctl-gateway; sleep 2

echo "== 11. Sudo launcher"
systemctl stop fhirctl-gateway
printf '#!/bin/sh\nexec %s gateway serve --stdio\n' "$BIN" >"$LAUNCH"; chown root:root "$LAUNCH"; chmod 0755 "$LAUNCH"
printf '%s\n' "Defaults!$LAUNCH !requiretty" "fhgw-agent ALL=(fhgw-gw) NOPASSWD: $LAUNCH \"\"" >/etc/sudoers.d/fhirctl-launch
chmod 0440 /etc/sudoers.d/fhirctl-launch
if ! visudo -cf /etc/sudoers.d/fhirctl-launch; then
  echo "NOTE this sudo ($(sudo --version | head -1)) refuses the !requiretty line; the rule goes in without it"
  printf '%s\n' "fhgw-agent ALL=(fhgw-gw) NOPASSWD: $LAUNCH \"\"" >/etc/sudoers.d/fhirctl-launch
  visudo -cf /etc/sudoers.d/fhirctl-launch
fi
write_host sudo
out=$(signed "$BIN" gateway install --config "$ETC/gateway.json" --host "$ETC/host.json" --key "$KEYS/admin.key" 2>&1); rc=$?
echo "$out"
if [ $rc = 0 ]; then pass "install (sudo launcher)"; else fail "install (sudo launcher) exit $rc" "$(grep FAIL <<<"$out")"; fi
ans=$(session fhgw-agent sudo -n -u fhgw-gw "$LAUNCH")
if grep -q female <<<"$ans"; then pass "sudo launcher session reads"; else fail "sudo launcher session" "$ans"; fi
ans=$(session fhgw-agent sudo -n -u fhgw-gw "$LAUNCH" extra)
if grep -q -e 'not allowed' -e 'a password is required' -e 'may not run' -e "can't do that" <<<"$ans"; then pass "sudo refuses an extra argument: ${ans:0:120}"; else fail "sudo launcher with an argument" "$ans"; fi
ans=$(session fhgw-agent sudo -n FHIRCTL_DEV=1 -u fhgw-gw "$LAUNCH")
if [ -n "$ans" ] && ! grep -q female <<<"$ans"; then pass "an environment variable through sudo is refused: ${ans:0:120}"; else fail "FHIRCTL_DEV through sudo" "$ans"; fi
ans=$(session fhgw-other sudo -n -u fhgw-gw "$LAUNCH")
if [ -n "$ans" ] && ! grep -q female <<<"$ans"; then pass "fhgw-other cannot use the launcher: ${ans:0:120}"; else fail "fhgw-other and the launcher" "$ans"; fi

echo "== 11b. Signals under the sudo launcher"
# A long session through a FIFO the test keeps open, as a desktop client does.
F=$(mktemp -u /tmp/fhsig.XXXXXX); mkfifo -m 0666 "$F.in"; : >"$F.out"; chmod 0666 "$F.out"
sudo -n -u fhgw-agent env -i PATH=/usr/bin:/bin sh -c "exec sudo -n -u fhgw-gw $LAUNCH <$F.in >$F.out 2>/dev/null" &
exec 7>"$F.in"
lines() { grep -c '"jsonrpc"' "$F.out"; }
wait_lines() { for _ in $(seq 50); do [ "$(lines)" -ge "$1" ] && return 0; sleep 0.1; done; return 1; }
printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}' '{"jsonrpc":"2.0","method":"notifications/initialized"}' >&7
wait_lines 1
SPID=$(pgrep -u fhgw-gw -f 'gateway serve --stdio' | head -1)
SUDOPID=$(pgrep -u root -f "sudo -n -u fhgw-gw $LAUNCH" | head -1)
out=$(sudo -n -u fhgw-agent kill -STOP "$SPID" 2>&1); rc=$?
if [ -n "$SPID" ] && [ $rc != 0 ] && grep -qi 'not permitted' <<<"$out"; then pass "the agent cannot stop its gateway session process: $out"; else fail "agent kill -STOP session (pid $SPID, exit $rc)" "$out"; fi
for sig in TSTP TTIN TTOU; do sudo -n -u fhgw-agent kill -"$sig" "$SUDOPID" 2>/dev/null; done
sleep 0.5
printf '%s\n' '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"fhir_read","arguments":{"resourceType":"Patient","id":"p1"}}}' >&7
if wait_lines 2 && grep '"id":2' "$F.out" | grep -q female; then pass "after TSTP, TTIN and TTOU to its own sudo, the session still serves"; else
  fail "session after stop signals" "$(cat "$F.out")" "$(ps -o pid,stat,user,cmd -p "$SPID" "$SUDOPID" 2>&1)"; fi
exec 7>&-
rm -f "$F.in" "$F.out"

echo "== 11c. Container runtimes on this host"
doctor() { "$BIN" gateway doctor --config "$ETC/gateway.json" --host "$ETC/host.json" 2>&1; }
if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  ls -l /var/run/docker.sock
  out=$(doctor); rc=$?
  if [ $rc = 0 ] && ! grep -q 'can use the container runtime socket' <<<"$out"; then pass "Docker runs here and the agent cannot use its socket: doctor passes"; else
    fail "doctor with Docker running (exit $rc)" "$(grep -i -e FAIL -e docker <<<"$out")"; fi
  usermod -aG docker fhgw-agent
  out=$(doctor); rc=$?
  if [ $rc != 0 ] && grep -qi 'docker' <<<"$out"; then pass "the agent in the docker group fails doctor: $(grep -i docker <<<"$out" | grep -i fail | head -1 | cut -c1-160)"; else
    fail "agent in docker group (exit $rc)" "$(grep -i -e FAIL -e docker <<<"$out")"; fi
  gpasswd -d fhgw-agent docker >/dev/null
  if command -v python3 >/dev/null 2>&1; then
    python3 -c '
import http.server
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.send_header("Api-Version","1.45"); self.send_header("Content-Type","text/plain"); self.end_headers(); self.wfile.write(b"OK")
    def log_message(self,*a): pass
http.server.HTTPServer(("127.0.0.1",2375),H).serve_forever()' &
    PYPID=$!; sleep 1
    out=$(doctor); rc=$?
    if [ $rc != 0 ] && grep -q 'answers as the Docker API' <<<"$out"; then pass "a loopback port answering as the Docker API fails doctor"; else
      fail "Docker API on loopback (exit $rc)" "$(grep -i -e FAIL -e docker <<<"$out")"; fi
    kill "$PYPID" 2>/dev/null
  else
    echo "NOTE no python3 here; the Docker API port check did not run"
  fi
else
  echo "NOTE no Docker on this machine; the container runtime checks did not run"
fi

echo "== 12. Log"
systemctl stop fhirctl-inboxd
out=$("$BIN" gateway verify-log --log "$STATE/log/gateway.log" --second-store "$STORE/second.jsonl" \
  --audit-pub "$ETC/audit.pub" --config "$ETC/gateway.json" 2>&1); rc=$?
echo "$out"
if [ $rc = 0 ] && grep -q '^OK: ' <<<"$out"; then pass "verify-log"; else fail "verify-log exit $rc" "$out"; fi
if [ ! -s "$STATE/log/gateway.log" ]; then fail "no log file to search"; elif grep -q -e 'Patient/p1' -e '"p1"' "$STATE/log/gateway.log"; then fail "the log holds a plain patient id"; else pass "no plain patient id in the log"; fi

kill "$UP_PID" 2>/dev/null
echo "== Result: $(grep -c ^PASS "$RESULTS") passed, $FAILS failed"
[ "$FAILS" = 0 ]
