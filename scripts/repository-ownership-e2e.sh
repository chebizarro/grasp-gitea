#!/usr/bin/env bash
# Single-quoted command bodies below expand inside the named container.
# shellcheck disable=SC2016
set -euo pipefail

# Local, disposable ownership proof. For a prebuilt full image, set
# E2E_USE_EXISTING_BRIDGE_IMAGE=true and GRASP_BRIDGE_IMAGE to its tag.
repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
tmp=$(mktemp -d "${TMPDIR:-/tmp}/grasp-ownership-e2e.XXXXXX")
project="grasp-ownership-${$}-$(printf %s "${tmp##*.}" | LC_ALL=C tr '[:upper:]' '[:lower:]')"
volume="$project-gitea-data"
export COMPOSE_PROJECT_NAME="$project" E2E_GITEA_DATA_VOLUME="$volume"
export COMPOSE_FILE="$repo_root/deploy/docker-compose.phase1-e2e.yml:$repo_root/deploy/docker-compose.hardening.yml:$repo_root/deploy/docker-compose.fullproxy.yml"
export E2E_NGINX_CONFIG=/dev/null E2E_TLS_CERT=/dev/null E2E_TLS_KEY=/dev/null # nginx is not started
export GITEA_ADMIN_USER=e2e-admin GITEA_IMAGE="${GITEA_IMAGE:-gitea/gitea:28.4.0}"
export USER_UID=1000 USER_GID=1000 BRIDGE_TOKENS_ENABLED=false
export GITEA_REPO_OWNERSHIP_AUTO_REPAIR=false
export GRASP_ADMIN_TOKEN_FILE="$tmp/grasp-admin-api-token"
export GRASP_CREDENTIAL_KEYS_FILE="$tmp/grasp-credential-keys"
export GRASP_EDGE_SECRET_FILE="$tmp/grasp-edge-shared-secret"
# shellcheck source=scripts/e2e-stack.sh
source "$repo_root/scripts/e2e-stack.sh"
init_e2e_stack false grasp-bridge:local-full

admin=ownership-e2e-admin-secret-0123456789
(
  umask 077
  printf %s "$admin" >"$GRASP_ADMIN_TOKEN_FILE"
  printf %s 'current:MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=' >"$GRASP_CREDENTIAL_KEYS_FILE"
  openssl rand -hex 32 >"$GRASP_EDGE_SECRET_FILE"
)
if [[ "${E2E_USE_EXISTING_BRIDGE_IMAGE:-false}" == true ]]; then
  export GRASP_GIT_CREDENTIALS=/dev/null # interpolation only; there is no build
fi

docker compose config --quiet
start_e2e_gitea repository-ownership-e2e
if [[ "${E2E_USE_EXISTING_BRIDGE_IMAGE:-false}" != true ]]; then
  docker compose build grasp-bridge
fi
docker compose up -d --no-build --wait --wait-timeout 90 grasp-bridge

bridge() { docker compose exec -T --user "$USER_UID:$USER_GID" grasp-bridge "$@"; }
gitea() { docker compose exec -T --user git gitea "$@"; }
gitea id git
bridge sh -ec '
  awk "/^(Uid|Gid|CapEff):/ { print }" /proc/1/status
  test "$(awk '\''$1=="Uid:" {print $3}'\'' /proc/1/status)" = "$USER_UID"
  test "$(awk '\''$1=="Gid:" {print $3}'\'' /proc/1/status)" = "$USER_GID"
  test "$(awk '\''$1=="CapEff:" {print $2}'\'' /proc/1/status)" = 0000000000000000
  for file in /run/grasp-secrets/grasp-*; do
    test "$(stat -c %a:%u:%g "$file")" = "400:$USER_UID:$USER_GID"
    test -r "$file"
  done
'
docker compose exec -T --user 12345:12345 grasp-bridge sh -ec 'test ! -r /run/grasp-secrets/grasp-admin-api-token'

# Provisioning through the running bridge installs an actual pre-receive hook
# into the Gitea-created bare repository; no fake installer or writable layer.
npub=npub10xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqpkge6d
pubkey=79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798
bridge wget -qO- --header="Authorization: Bearer $admin" --header='Content-Type: application/json' \
  --post-data="{\"npub\":\"$npub\",\"pubkey\":\"$pubkey\",\"repo_id\":\"ownership\"}" http://127.0.0.1:8090/provision
path=$(gitea find /data/git/repositories -name ownership.git -type d)
owner=${path%/*}; owner=${owner##*/}
gitea test -x "$path/hooks/pre-receive"
gitea grep -q /opt/grasp/grasp-pre-receive "$path/hooks/pre-receive"

# Exercise Gitea's HTTP receive-pack, not a direct bare-repository write.
# Publish the signed state first so the installed hook can authorize the push.
(
  cd "$repo_root"
  CGO_ENABLED=0 GOOS=linux GOARCH="$(docker image inspect --format '{{.Architecture}}' "$GITEA_IMAGE")" \
    go build -o "$tmp/ownership-state" ./scripts/repository-ownership-state.go
)
docker compose cp "$tmp/ownership-state" gitea:/tmp/ownership-state
gitea sh -ec '
  work=$(mktemp -d)
  cd "$work"
  git init -q -b main
  git -c user.name=Ownership -c user.email=ownership@example.invalid commit -qm ownership --allow-empty
  /tmp/ownership-state "$(git rev-parse HEAD)"
  git push "http://e2e-admin:phase1-e2e-password@127.0.0.1:3000/$1/ownership.git" main
' sh "$owner"
gitea git --git-dir="$path" rev-parse --verify refs/heads/main
gitea sh -ec '
  find "$1" \( ! -user git -o ! -group git \) -print > /tmp/ownership-e2e-mismatches
  cat /tmp/ownership-e2e-mismatches
  test ! -s /tmp/ownership-e2e-mismatches
  stat -c "%u:%g %a %n" "$1/config" "$1/hooks/pre-receive" "$1/refs/heads/main"
' sh "$path"
bridge wget -qO- http://127.0.0.1:8090/ready
printf '\nPASS: bridge installed hooks as Gitea git; Gitea pushed and all repository paths match git:git\n'

# Exercise root repair only in a maintenance window. No writers are active.
docker compose stop grasp-bridge gitea
bridge_path=/gitea-data/${path#/data/}
docker compose run --rm --no-deps --entrypoint /bin/sh grasp-bridge -ec '
  chown 0:0 "$1/HEAD"
  chmod 0400 "$1/HEAD"
' sh "$bridge_path"
docker compose run --rm --no-deps -e GITEA_REPO_OWNERSHIP_AUTO_REPAIR=true grasp-bridge sh -ec '
  test "$(stat -c %u:%g:%a "$1/HEAD")" = "$USER_UID:$USER_GID:600"
  stat -c "%u:%g %a %n" "$1/HEAD"
' sh "$bridge_path"
printf 'PASS: explicit offline repair restored root-owned read-only HEAD\n'
