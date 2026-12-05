#!/usr/bin/env bash
# Disposable stock-client qualification on macOS; never fall back to unsandboxed ngit.
set -euo pipefail

start_ngit_edge() {
 local run=$1 public=$2 tls=$3
 command -v sandbox-exec >/dev/null || { echo 'BLOCKED: sandbox-exec required' >&2; exit 2; }
 mkdir "$run/client"
 cat >"$run/client.sb" <<EOF
(version 1)
(allow default)
(deny network*)
(deny mach-lookup)
(allow network-outbound (remote tcp "localhost:$public"))
(allow network-outbound (remote tcp "localhost:$tls"))
EOF
 cat >"$run/bridge.sb" <<'EOF'
(version 1)
(allow default)
(deny network-outbound)
(allow network-outbound (remote tcp "localhost:*"))
EOF
 # One-use CA, scoped to the harness; never install it in the system trust store.
 (
  umask 077
  openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=grasp-local-audit \
   -addext 'basicConstraints=critical,CA:TRUE' -keyout "$run/ca.key" -out "$run/ca.crt"
  openssl req -new -newkey rsa:2048 -nodes -subj /CN=127.0.0.1 -keyout "$run/tls.key" -out "$run/tls.csr"
  printf 'basicConstraints=critical,CA:FALSE\nsubjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n' >"$run/tls.ext"
  openssl x509 -req -in "$run/tls.csr" -CA "$run/ca.crt" -CAkey "$run/ca.key" -CAcreateserial \
   -days 1 -extfile "$run/tls.ext" -out "$run/tls.crt"
 ) 2>"$run/tls.log" || { cat "$run/tls.log" >&2; return 2; }
 cat >"$run/edge.py" <<'PY'
import asyncio, ssl, sys

async def proxy(reader, writer):
    async def pump(src, dst):
        while data := await src.read(65536):
            dst.write(data)
            await dst.drain()
    try:
        upstream, downstream = await asyncio.open_connection('127.0.0.1', int(sys.argv[2]))
        try:
            tasks = [asyncio.create_task(pump(reader, downstream)),
                     asyncio.create_task(pump(upstream, writer))]
            _, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            for task in pending:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
        finally:
            downstream.close()
    finally:
        writer.close()

async def main():
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(sys.argv[3], sys.argv[4])
    async with await asyncio.start_server(proxy, '127.0.0.1', int(sys.argv[1]), ssl=tls) as server:
        print('ready', flush=True)
        await server.serve_forever()

asyncio.run(main())
PY
 python3 "$run/child.py" python3 "$run/edge.py" "$tls" "$public" "$run/tls.crt" "$run/tls.key" >"$run/edge.log" 2>&1 &
 # shellcheck disable=SC2034 # Consumed by the audit runner that sources this function.
 edge_pid=$!
 # shellcheck disable=SC2034 # Consumed by the audit runner.
 bridge_launcher=(sandbox-exec -f "$run/bridge.sb")
}

step() {
 local rc=0
 printf '+ ' >&2; printf '%q ' "$@" >&2; printf '\n' >&2
 "$@" || rc=$?
 printf 'exit=%d\n' "$rc" >&2
 return "$rc"
}

check_network() {
 # Check both the allowed endpoint and direct non-loopback/other-port TCP.
 # Require an OS permission denial, not a timeout or absent route.
 step python3 - "$port" "$tls_port" <<'PY'
import errno, socket, sys
port = int(sys.argv[1])
for allowed in (port, int(sys.argv[2])):
    with socket.create_connection(('127.0.0.1', allowed), timeout=3):
        pass
for address in [('192.0.2.1', port), ('127.0.0.1', port - 1), ('2001:db8::1', port)]:
    try:
        with socket.create_connection(address, timeout=3):
            raise SystemExit(f'BLOCKED: connection unexpectedly allowed to {address}')
    except OSError as error:
        if error.errno not in (errno.EPERM, errno.EACCES):
            raise SystemExit(f'BLOCKED: expected policy denial of {address}: {error}')
        print(f'policy denied {address}: errno={error.errno}')
PY
}

client() {
 local run=$1 bin=$2 port=$3 tls_port=$4 profiles=$5
 local origin="http://127.0.0.1:$port" relay="ws://127.0.0.1:$port"
 export HOME="$run/client" TMPDIR="$run/tmp"
 export XDG_CONFIG_HOME="$HOME/config" XDG_DATA_HOME="$HOME/data" XDG_CACHE_HOME="$HOME/cache"
 export XDG_STATE_HOME="$HOME/state" XDG_RUNTIME_DIR="$HOME/runtime"
 export GIT_CONFIG_GLOBAL="$HOME/gitconfig" GIT_CONFIG_NOSYSTEM=1 GIT_TERMINAL_PROMPT=0
 export NGIT_CACHE_DIR="$HOME/ngit-cache" NGIT_SECRET_STORAGE=file
 export NGIT_RELAY_DEFAULT_SET="$relay" NGIT_RELAY_ANNOUNCEMENT_INDEXER_SET="$relay"
 export NGIT_RELAY_BLASTER_SET="$relay" NGIT_RELAY_SIGNER_FALLBACK_SET="$relay"
 export NGIT_GRASP_DEFAULT_SET="$origin" SSL_CERT_FILE="$run/ca.crt" GIT_SSL_CAINFO="$run/ca.crt"
 export PATH="$bin:$PATH"
 mkdir -p "$XDG_CONFIG_HOME" "$XDG_DATA_HOME" "$XDG_CACHE_HOME" "$XDG_STATE_HOME" "$XDG_RUNTIME_DIR"
 cd "$HOME"
 check_network
 step ngit --version
 step ngit --customize >"$HOME/ngit-settings"
 for key in NGIT_RELAY_DEFAULT_SET NGIT_RELAY_ANNOUNCEMENT_INDEXER_SET NGIT_RELAY_BLASTER_SET NGIT_RELAY_SIGNER_FALLBACK_SET NGIT_GRASP_DEFAULT_SET; do
  grep -q "$key" "$HOME/ngit-settings" || { echo "BLOCKED: unknown relay setting $key" >&2; return 2; }
 done
 umask 077
 openssl rand -hex 32 >owner.key
 openssl rand -hex 32 >contributor.key
 step git config --global user.name 'Local audit'
 step git config --global user.email 'audit@example.test'
 step git config --global nostr.signer-socket false
 step git config --global nostr.repo-relay-only true
 step git config --global nostr.skill-reminders false
 step git init -b main owner
 cd owner
 if [[ $profiles != off ]]; then
  mkdir -p .grasp/nix/workflows
  cat >.grasp/nix/workflows/disposable.yaml <<'YAML'
version: 1
system: x86_64-linux
on:
  push: {branches: [main]}
  pull_request: {types: [opened]}
jobs:
  smoke: {build: packages.x86_64-linux.fixture}
YAML
  # Pure fixture source; the scripted provider does not build the derivation.
  cat >flake.nix <<'NIX'
{ outputs = { self }: { packages.x86_64-linux.fixture = builtins.derivation {
    name = "grasp-local-ci"; system = "x86_64-linux"; builder = "/bin/false";
  }; }; }
NIX
  printf '%s\n' '{"nodes":{"root":{}},"root":"root","version":7}' >flake.lock
  step git add .grasp/nix/workflows/disposable.yaml flake.nix flake.lock
 fi
 step git commit --allow-empty -m 'Local audit initial commit'
 step ngit --nsec-file "$HOME/owner.key" --repo-relay-only init --name w13-local --identifier w13-local --description 'Disposable W13 test' --grasp-server "$origin" --json
 local nostr_url remote npub
 step git remote -v >"$HOME/remotes"
 read -r remote nostr_url _ <"$HOME/remotes"
 [[ $nostr_url == nostr://npub1* ]] || { echo 'No canonical nostr remote' >&2; return 1; }
 npub=${nostr_url#nostr://}; npub=${npub%%/*}
 [[ $npub =~ ^npub1[0-9a-z]{58}$ ]] || { echo 'No npub in nostr remote' >&2; return 1; }
 step git clone "$nostr_url" "$HOME/nostr-clone"
 step git clone "https://127.0.0.1:$tls_port/$npub/w13-local.git" "$HOME/https-clone"
 step ngit account login --nsec-file "$HOME/owner.key" --secret-storage file
 step git commit --allow-empty -m 'Local audit second commit'
 step git push "$remote" main
 step git commit --allow-empty -m 'Local audit third commit'
 step git push "$remote" main
 step git rev-parse HEAD >"$HOME/commit"
 local commit
 read -r commit <"$HOME/commit"
 cd "$HOME/nostr-clone"
 step git fetch origin
 step git switch -c pr/w13 origin/main
 printf 'git-first contribution\n' >git-first.txt
 step git add git-first.txt
 step git commit -m 'Local audit contributor commit'
 step git rev-parse HEAD >"$HOME/pr-tip"
 step ngit --nsec-file "$HOME/contributor.key" --repo-relay-only send --force-pr --subject 'Local audit PR' --description 'Disposable PR' --json HEAD~1 >"$HOME/pr.json"
 cat "$HOME/pr.json"
 step ngit pr list --json
 # Stop unless the stock command returned a root reference; do not infer it from unrelated events.
 local pr
 pr=$(python3 - "$HOME/pr.json" <<'PY'
import json, re, sys
text = json.dumps(json.load(open(sys.argv[1])))
ids = set(re.findall(r'\bnevent1[023456789acdefghjklmnpqrstuvwxyz]+\b', text))
if len(ids) != 1:
    raise SystemExit('expected exactly one PR event reference in ngit send output')
print(ids.pop())
PY
 )
 step git clone "$nostr_url" "$HOME/pr-review"
 (cd "$HOME/pr-review" && step ngit pr checkout "$pr" && test -f git-first.txt)
 if [[ $profiles == off ]]; then return; fi
 step git switch -c pr/event-first origin/main
 printf 'event-first contribution\n' >event-first.txt
 step git add event-first.txt
 step git commit -m 'Local audit event-first contributor commit'
 step git rev-parse HEAD >>"$HOME/pr-tip"
 # The server-base form explicitly selects the local GRASP-06 contributor
 # endpoint and gives the stock client the matching relay origin for staging.
 step ngit --nsec-file "$HOME/contributor.key" --repo-relay-only --verbose send --git-server "$origin" --force-pr --subject 'Local audit event-first PR' --description 'Disposable second PR' --json HEAD~1 >"$HOME/event-first.json"
 cat "$HOME/event-first.json"
 local second_pr
 second_pr=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["id"])' "$HOME/event-first.json")
 printf '%s\n%s\n' "$pr" "$second_pr" >"$HOME/pr-root"
 (cd "$HOME/pr-review" && step ngit pr checkout "$second_pr" && test -f event-first.txt)
 local ci_rc=0
 # ngit --watch is event-driven. The watchdog bounds a missing run; a zero
 # watch exit alone is not a terminal success receipt.
 for target in "$commit" "$pr"; do
  step python3 - "$target" <<'PY' || ci_rc=1
import subprocess, sys
try:
    sys.exit(subprocess.run(['ngit', 'ci', 'status', sys.argv[1], '--watch', '--json'], timeout=65).returncode)
except subprocess.TimeoutExpired:
    sys.exit(124)
PY
  step ngit ci status "$target" --json >"$HOME/ci.json"
  cat "$HOME/ci.json"
  step python3 - "$HOME/ci.json" <<'PY' || ci_rc=1
import json, sys
result = json.load(open(sys.argv[1]))['ci']
if (result['state'], result['conclusion']) != ('concluded', 'success'):
    raise SystemExit('no successful scripted CI result')
PY
 done
 return "$ci_rc"
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
 if [[ ${1:-} == --client ]]; then
  shift
  [[ $# == 5 && -f $1/client.sb ]] || exit 2
  # shellcheck disable=SC2016 # Expand positional parameters inside the sandbox.
  exec sandbox-exec -f "$1/client.sb" bash -c 'source "$1"; shift; client "$@"' bash "$0" "$@"
 fi
 [[ $# -le 2 ]] || { echo "Usage: $0 [NGIT_BIN_DIR] [PORT_BASE]" >&2; exit 2; }
 exec bash "$(dirname "$0")/grasp-audit-local.sh" --ngit-e2e "${1:-$HOME/.local/bin}" 02,06,lifecycle "${2:-24280}"
fi
