#!/usr/bin/env bash
# Run the public GRASP audit against an isolated full bridge and disposable Gitea.
set -euo pipefail

usage() { echo "Usage: $0 NGIT_GRASP_CHECKOUT [PROFILES] [PORT_BASE] (profiles: off or a comma-separated list of 02,03,05,06,lifecycle; default 02,06)" >&2; exit 2; }
mode=audit
if [[ ${1:-} == --ngit-e2e ]]; then
 mode=ngit
 shift
fi
[[ $# -ge 1 && $# -le 3 ]] || usage
reference=$(cd "$1" && pwd -P)
profiles=${2:-02,06}
base=${3:-24120}
[[ $base =~ ^[0-9]{4,5}$ && $base -ge 1024 && $base -le 65532 ]] || usage
case "$profiles" in
 off) ;;
 *) [[ $profiles =~ ^(02|03|05|06|lifecycle)(,(02|03|05|06|lifecycle))*$ ]] || usage ;;
esac
has() { [[ ",$profiles," == *",$1,"* ]]; }
if (has 03 || has 05 || has 06 || has lifecycle) && ! has 02; then usage; fi
if [[ $mode == audit ]]; then
 [[ -f "$reference/grasp-audit/Cargo.toml" ]] || usage
else
 [[ -x "$reference/ngit" && -x "$reference/git-remote-nostr" && $base -le 65531 ]] || usage
fi
repo=$(cd "$(dirname "$0")/.." && pwd -P)
if [[ -d "$HOME/Library/Caches" ]]; then parent="$HOME/Library/Caches"; else parent="$HOME"; fi
# Production rejects world-writable ancestors (including /tmp) for PR storage.
run=$(mktemp -d "$parent/grasp-audit-local.XXXXXXXX")
label="grasp-audit-local=${run##*.}"
forge="grasp-audit-gitea-${run##*.}"
builder="grasp-audit-hook-${run##*.}"
bridge_pid='' child_pid='' edge_pid='' fixture_pid=''
# shellcheck disable=SC2329 # Invoked by the EXIT trap via cleanup.
stop_group() {
 local pid=$1
 [[ -n $pid ]] || return 0
 kill -TERM -- "-$pid" 2>/dev/null || kill -TERM "$pid" 2>/dev/null || :
 # Let compilers, hooks and other descendants stop before deleting their
 # working tree. Do not wait indefinitely for a child that ignores TERM.
 python3 - "$pid" <<'PY'
import os, signal, sys, time
pid = int(sys.argv[1])
deadline = time.monotonic() + 2
try:
    while time.monotonic() < deadline:
        os.killpg(pid, 0)
        time.sleep(0.025)
    os.killpg(pid, signal.SIGKILL)
except ProcessLookupError:
    pass
PY
 wait "$pid" 2>/dev/null || :
}
# shellcheck disable=SC2329 # Invoked by the EXIT trap.
cleanup() {
 local rc=$?
 trap - EXIT
 trap '' INT TERM HUP
 stop_group "$child_pid"
 stop_group "$edge_pid"
 stop_group "$fixture_pid"
 stop_group "$bridge_pid"
 docker rm -fv "$builder" "$forge" >/dev/null 2>&1 || :
 local remaining
 if remaining=$(docker ps -aq --filter "label=$label" 2>/dev/null) && [[ -n $remaining ]]; then
  printf 'cleanup could not remove task containers: %s\n' "$remaining" >&2
 fi
 python3 - "$run" <<'PY' || printf 'cleanup could not remove temporary tree: %s\n' "$run" >&2
import pathlib, shutil, sys
p = pathlib.Path(sys.argv[1])
if not p.is_absolute() or not p.name.startswith('grasp-audit-local.'):
    raise SystemExit('refused cleanup of unexpected path')
shutil.rmtree(p)
PY
 exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP
mkdir "$run/tmp"
export TMPDIR="$run/tmp"
cat >"$run/child.py" <<'PY'
import os, sys
os.setsid()
os.execvp(sys.argv[1], sys.argv[1:])
PY
managed() {
 local rc=0
 python3 "$run/child.py" "$@" & child_pid=$!
 wait "$child_pid" || rc=$?
 child_pid=
 return "$rc"
}

cd "$repo"
export GIT_TERMINAL_PROMPT=0
printf 'Building disposable binaries\n' >&2
if [[ $mode == audit ]]; then
 managed env CARGO_TARGET_DIR="$run/cargo" cargo build --locked --manifest-path "$reference/grasp-audit/Cargo.toml" --bin grasp-audit >&2
fi
managed go build -tags full -o "$run/bridge" ./cmd/grasp-bridge >&2
# Build the Linux hook against the same checkout and cached modules. Do not
# mount host credentials into the container or fetch dependencies from it.
managed go mod download >&2
managed docker run --rm --name "$builder" --label "$label" --network none \
 -v "$repo:/src:ro" -v "$(go env GOMODCACHE):/gomod:ro" -v "$run:/out" \
 -e GOMODCACHE=/gomod -e GOPROXY=off -e GOSUMDB=off -w /src golang:1.26-trixie \
 go build -tags netgo -ldflags '-linkmode external -extldflags -static' -o /out/hook ./cmd/grasp-pre-receive >&2

public=$((base+1)); embedded=$((base+2)); hook_port=$((base+3)); origin="http://127.0.0.1:$public"
python3 - "$base" "$public" "$embedded" "$hook_port" <<'PY'
import socket, sys
for address, port in zip(('127.0.0.1', '127.0.0.1', '0.0.0.0', '127.0.0.1'), sys.argv[1:]):
    with socket.socket() as s:
        s.bind((address, int(port)))
PY
mkdir -p "$run/gitea/git/repositories" "$run/state"
relay_url="ws://127.0.0.1:$public"
bridge_launcher=()
if [[ $mode == ngit ]]; then
 tls=$((base+4))
 # shellcheck source=scripts/ngit-e2e-local.sh
 source "$repo/scripts/ngit-e2e-local.sh"
 start_ngit_edge "$run" "$public" "$tls"
fi
forge_password="Audit-$(openssl rand -hex 20)"
forge_flags=()
flags=()
if has 02 || [[ $mode == ngit ]]; then
 # Hosted pushes use the same hidden credential and authenticated hook
 # lookup as the guarded deployment. This token is scoped to this run.
 hook_token=$(openssl rand -hex 32)
 printf '%s\n' "$hook_token" >"$run/hook-token"
 chmod 644 "$run/hook-token" # Gitea's unprivileged hook user; parent is 0700.
 forge_flags=(-v "$run/hook-token:/run/secrets/grasp-admin-api-token:ro" -e "GRASP_HOOK_ADMIN_URL=http://host.docker.internal:$public" -e "GRASP_HOOK_STATE_URL=http://host.docker.internal:$hook_port")
 flags=("GIT_BACKEND_USER=auditadmin" "GIT_BACKEND_PASSWORD=$forge_password" "ADMIN_API_TOKEN=$hook_token" "GRASP_GIT_HOOK_LISTEN=127.0.0.1:$hook_port")
fi
if [[ $mode == ngit ]]; then forge_flags+=(-e GITEA__log__LEVEL=trace); fi
managed docker run --rm -d --name "$forge" --label "$label" --add-host host.docker.internal:host-gateway \
 -p "127.0.0.1:$base:3000" -v "$run/gitea:/data" -v "$run/hook:/usr/local/bin/grasp-pre-receive:ro" \
 -e GITEA__repository__ROOT=/data/git/repositories -e GITEA__database__DB_TYPE=sqlite3 \
 -e GITEA__database__PATH=/data/gitea/gitea.db -e GITEA__security__INSTALL_LOCK=true \
 -e "GITEA__server__ROOT_URL=$origin/" -e GITEA__server__DISABLE_SSH=true ${forge_flags[@]+"${forge_flags[@]}"} "${GITEA_IMAGE:-gitea/gitea:1.24.6}" >&2
managed curl --retry 15 --retry-all-errors --retry-delay 1 --max-time 3 -fsS "http://127.0.0.1:$base/api/v1/version" >&2
managed docker exec -u git "$forge" gitea admin user create --username auditadmin \
 --password "$forge_password" --email audit@example.test --admin --must-change-password=false >&2
token=$(docker exec -u git "$forge" gitea admin user generate-access-token --username auditadmin --token-name local-audit --scopes all --raw)
cat >"$run/key.go" <<'GO'
package main
import ("crypto/rand"; "fmt"; "fiatjaf.com/nostr/nip19")
func main(){var k [32]byte; if _,err:=rand.Read(k[:]);err!=nil{panic(err)};fmt.Println(nip19.EncodeNsec(k))}
GO
umask 077
managed go run "$run/key.go" >"$run/service-key"
openssl rand -hex 32 >"$run/audit-key"
for p in 02 03 05 06; do
 enabled=false
 if has "$p"; then enabled=true; fi
 flags+=("GRASP${p}_ENABLED=$enabled")
done
if has 02; then flags+=("GRASP_SERVICE_SIGNER_FILE=$run/service-key"); fi
if has lifecycle; then flags+=(GRASP_LIFECYCLE_ENABLED=true GITEA_FULL_PROXY_ENABLED=true); fi
if [[ $mode == ngit ]] && has 02; then
 managed go build -o "$run/ngit-fixture" ./scripts/ngit-fixture
 managed go run "$run/key.go" >"$run/provider-key"
 managed go run "$run/key.go" >"$run/coordinator-key"
 provider=$("$run/ngit-fixture" pubkey "$run/provider-key")
 flags+=(GRASP_CI_ENABLED=true GRASP_CI_NIX_ENABLED=true CI_TRIGGER_REPOS='*'
  "GRASP_CI_COORDINATOR_SIGNER_FILE=$run/coordinator-key" "GRASP_CI_PROVIDER_PUBKEYS=$provider"
  "GRASP_CI_RELAYS=ws://localhost:$embedded")
fi
# The empty environment prevents loading operator credentials, relay URLs,
# policy files or features other than those enabled above.
python3 "$run/child.py" "${bridge_launcher[@]+"${bridge_launcher[@]}"}" env -i PATH="$PATH" HOME="$run" TMPDIR="$run/tmp" \
 GITEA_URL="http://127.0.0.1:$base" GITEA_ADMIN_TOKEN="$token" GITEA_ADMIN_USER=auditadmin \
 LISTEN="127.0.0.1:$public" DB_PATH="$run/state/bridge.db" GRASP_CONFIG_PATH="$run/state/config.json" \
 GITEA_REPOSITORIES_PATH="$run/gitea/git/repositories" EMBEDDED_RELAY=true EMBEDDED_RELAY_PORT="$embedded" EMBEDDED_RELAY_DB="$run/state/relay" \
 GRASP_PUBLIC_URL="$origin" BRIDGE_PUBLIC_URL="$origin" GRASP_RELAY_URL="$relay_url" CLONE_PREFIX="$origin" \
 HOOK_BINARY_PATH=/usr/local/bin/grasp-pre-receive HOOK_RELAY_URL="ws://host.docker.internal:$embedded" \
 RELAY_URLS= NOSTR_RELAYS= BRIDGE_TOKENS_ENABLED=false AUTH_ENABLED=false \
 "${flags[@]}" "$run/bridge" >"$run/bridge.log" 2>&1 & bridge_pid=$!
if ! managed curl --retry 15 --retry-all-errors --retry-delay 1 --max-time 3 -fsS -H 'Accept: application/nostr+json' "http://127.0.0.1:$public/" >"$run/nip11.json"; then
 tail -30 "$run/bridge.log" >&2; exit 2
fi
python3 - "$run/nip11.json" "$profiles" <<'PY'
import json, sys
advertised = set(json.load(open(sys.argv[1])).get('supported_grasps', []))
expected = {'GRASP-01'} | ({'GRASP-'+p for p in sys.argv[2].split(',') if p != 'lifecycle'} if sys.argv[2] != 'off' else set())
if advertised != expected:
    raise SystemExit('unexpected advertised profiles: %s (expected %s)' % (sorted(advertised), sorted(expected)))
PY
if [[ $mode == ngit ]]; then
 if has 02; then
  python3 "$run/child.py" sandbox-exec -f "$run/bridge.sb" "$run/ngit-fixture" serve "$embedded" "$run/provider-key" "$run/coordinator-key" >"$run/fixture.log" 2>&1 &
  fixture_pid=$!
 fi
 rc=0
 managed env -i PATH="$PATH" HOME="$run" bash "$repo/scripts/ngit-e2e-local.sh" --client "$run" "$reference" "$public" "$tls" "$profiles" || rc=$?
 if [[ -s $run/client/pr-root && -x $run/ngit-fixture ]]; then
  native_rc=0
  (set -e
   repo_api=$(curl -fsS -H "Authorization: token $token" "http://127.0.0.1:$base/api/v1/repos/search?q=w13-local" | python3 -c 'import json,sys; d=json.load(sys.stdin)["data"]; assert len(d)==1; print(d[0]["full_name"])') || exit 1
   curl -fsS -H "Authorization: token $token" "http://127.0.0.1:$base/api/v1/repos/$repo_api/pulls?state=all" >"$run/native-pulls.json" || exit 1
   roots=()
   while IFS= read -r nevent; do
    native_root=$("$run/ngit-fixture" event-id "$nevent") || exit 1
    roots+=("$native_root")
   done <"$run/client/pr-root"
   checks=0
   python3 - "$run/native-pulls.json" "$run/client/pr-tip" "${roots[@]}" <<'PY' || checks=1
import json, pathlib, sys
r = {p['head']['label']: (p['number'], p['head']['sha']) for p in json.load(open(sys.argv[1]))}
print('native PR heads:', r)
tips = pathlib.Path(sys.argv[2]).read_text().splitlines()
if len(tips) != len(sys.argv[3:]) or not all(r.get('grasp-reflected/' + root, (None, None))[1] == tip for root, tip in zip(sys.argv[3:], tips)):
    raise SystemExit('one or more PR roots have no matching native pull request at the expected commit')
PY
   read -r commit <"$run/client/commit" || exit 1
   IFS= read -r pr_tip <"$run/client/pr-tip" || exit 1
   for oid in "$commit" "$pr_tip"; do
    curl -fsS -H "Authorization: token $token" "http://127.0.0.1:$base/api/v1/repos/$repo_api/commits/$oid/statuses" | python3 -c 'import json,sys; s=json.load(sys.stdin); print("native statuses for", sys.argv[1], [(x["context"], x["status"]) for x in s]); assert any(x["status"]=="success" and x["context"].endswith("/.grasp/nix/workflows/disposable.yaml") for x in s)' "$oid" || checks=1
   done
   exit "$checks"
  ) || native_rc=$?
  echo "native Gitea verification exit=$native_rc"
  if (( native_rc != 0 && rc == 0 )); then rc=$native_rc; fi
 fi
 if (( rc != 0 )) || grep -q 'create native pull request: gitea API status=500' "$run/bridge.log"; then
  echo 'native PR diagnostic (before cleanup)' >&2
  grep 'create native pull request: gitea API status=500' "$run/bridge.log" | tail -12 >&2 || :
  tail -35 "$run/bridge.log" >&2
  docker logs "$forge" 2>&1 | grep -E 'base ref:|Permission Denied:|POST /api/v1/repos/[^ ]+/pulls' | tail -12 >&2 || :
  curl -fsS -H "Authorization: token $token" "http://127.0.0.1:$base/api/v1/repos/search?q=w13-local" | python3 -c 'import json,sys; print([{k:r.get(k) for k in ("full_name", "empty", "mirror", "private", "archived", "permissions", "default_branch")} for r in json.load(sys.stdin)["data"]])' >&2 || :
  docker exec -u git "$forge" sh -c 'for p in /data/git/repositories/*/w13-local.git; do git --git-dir "$p" for-each-ref refs/heads; done' >&2 || :
 fi
 if [[ -f $run/fixture.log ]]; then cat "$run/fixture.log" >&2; fi
 exit "$rc"
fi
cmd=("$run/cargo/debug/grasp-audit" audit --service "$origin" --spec all --mode isolated --local --nsec-file "$run/audit-key" --json)
printf '%q ' "${cmd[@]}" >&2; echo >&2
rc=0
managed "${cmd[@]}" >"$run/audit.json" || rc=$?
cat "$run/audit.json"
if (( rc != 0 )); then
 grep '"level":"ERROR"' "$run/bridge.log" | tail -15 >&2 || :
fi
audit_rc=$rc; rc=0
python3 - "$run/audit.json" "$audit_rc" "$(dirname "$0")/grasp-audit-waivers.txt" >&2 <<'PY' || rc=$?
import json, sys
print('audit exit:', sys.argv[2])
waived = {line.split('\t')[0] for line in open(sys.argv[3]) if line.strip() and not line.startswith('#')}
unwaived = 0
try:
    result = json.load(open(sys.argv[1]))
except ValueError:
    print('audit produced no valid JSON')
    raise SystemExit(1)
for spec in result['specs']:
    print(spec['id'], *(f'{k}={v}' for k, v in spec['counts'].items()))
    for test in spec['tests']:
        if test['outcome'] != 'pass':
            is_waived = test['outcome'] == 'fail' and test['id'] in waived
            unwaived += test['outcome'] == 'fail' and not is_waived
            print('waived' if is_waived else test['outcome'], test['id'], test.get('failure', test.get('skip_reason', '')))
# Exit 0 only when the audit completed and every failed check is waived.
failed = sum(spec['counts']['failed'] for spec in result['specs'])
raise SystemExit(0 if unwaived == 0 and (sys.argv[2] == '0' or failed > 0) else int(sys.argv[2]) or 1)
PY
exit "$rc"
