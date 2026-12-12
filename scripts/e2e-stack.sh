#!/usr/bin/env bash
# Sourced by local Compose E2E scripts after setting their project and fixtures.
# shellcheck disable=SC2154

init_e2e_stack() {
  e2e_keep_stack=$1
  if [[ "${E2E_USE_EXISTING_BRIDGE_IMAGE:-false}" == true ]]; then
    export GRASP_BRIDGE_IMAGE="${GRASP_BRIDGE_IMAGE:-$2}"
  else
    # Never overwrite a shared or caller-provided tag for a disposable build.
    export GRASP_BRIDGE_IMAGE="grasp-bridge:$project"
  fi
  trap cleanup_e2e_stack EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
}

cleanup_e2e_stack() {
  local status=$? label='{{index .Labels "com.docker.compose.project"}}'
  if [[ -n "${load_pid:-}" ]]; then
    kill "$load_pid" >/dev/null 2>&1 || true
    wait "$load_pid" >/dev/null 2>&1 || true
  fi
  if (( status != 0 )); then
    docker compose -p "$project" ps >&2 || true
    docker compose -p "$project" logs --no-color --tail=200 >&2 || true
  fi
  if [[ "$e2e_keep_stack" == true ]]; then
    echo "keeping stack $project and fixtures $tmp" >&2
    return "$status"
  fi
  docker compose -p "$project" down --volumes --remove-orphans || true
  if [[ -n "${volume:-}" && "$(docker volume inspect --format "$label" "$volume" 2>/dev/null)" == "$project" ]]; then
    docker volume rm "$volume" || true
  fi
  if [[ "${E2E_USE_EXISTING_BRIDGE_IMAGE:-false}" != true &&
        "$(docker image inspect --format '{{index .Config.Labels "com.docker.compose.project"}}' "$GRASP_BRIDGE_IMAGE" 2>/dev/null)" == "$project" ]]; then
    docker image rm "$GRASP_BRIDGE_IMAGE" || true
  fi
  rm -rf "${tmp:?}"
  return "$status"
}

start_e2e_stack() {
  if [[ "${E2E_USE_EXISTING_BRIDGE_IMAGE:-false}" == true ]]; then
    docker compose up -d --no-build
  elif [[ -n "$1" ]]; then
    # Build the shared replica image once, not once per service.
    docker compose build "$1"
    docker compose up -d --no-build
  else
    docker compose up -d --build
  fi
}

start_e2e_gitea() {
  docker volume create --label "com.docker.compose.project=$project" "$volume" >/dev/null
  echo "[setup] starting exact deployed Gitea image: $GITEA_IMAGE"
  docker compose up -d --no-deps gitea
  for _ in $(seq 1 90); do
    docker compose exec -T gitea wget -qO- http://127.0.0.1:3000/api/healthz >/dev/null 2>&1 && break
    sleep 1
  done
  docker compose exec -T gitea wget -qO- http://127.0.0.1:3000/api/healthz >/dev/null

  docker compose exec -T --user git gitea gitea admin user create \
    --config /data/gitea/conf/app.ini --username e2e-admin --password 'phase1-e2e-password' \
    --email e2e-admin@example.invalid --admin --must-change-password=false >/dev/null
  E2E_GITEA_ADMIN_TOKEN="$(docker compose exec -T --user git gitea gitea admin user generate-access-token \
    --config /data/gitea/conf/app.ini --username e2e-admin --token-name "$1" --scopes all --raw | tr -d '\r\n')"
  test -n "$E2E_GITEA_ADMIN_TOKEN"
  export E2E_GITEA_ADMIN_TOKEN
}

# The production vhost uses two replicas. These suites start one bridge,
# which serves HTTP and the embedded relay on distinct ports.
write_single_bridge_e2e_vhost() {
  local template=$1 edge_secret=$2
  sed -e 's/YOUR_DOMAIN/grasp.test/g' \
    -e "s/REPLACE_WITH_GRASP_EDGE_SHARED_SECRET/${edge_secret}/g" \
    -e 's/server grasp-bridge-a:/server grasp-bridge:/' \
    -e '/server grasp-bridge-b:/d' \
    -e 's#/etc/letsencrypt/live/grasp.test/fullchain.pem#/etc/nginx/tls/tls.crt#g' \
    -e 's#/etc/letsencrypt/live/grasp.test/privkey.pem#/etc/nginx/tls/tls.key#g' \
    "$template" >"$E2E_NGINX_CONFIG"
}

write_e2e_upstream() {
cat >"$E2E_UPSTREAM_CONFIG" <<'NGINX'
server {
    listen 80;
    location = /api/healthz { return 200 "healthy\n"; }
    location / {
        if ($http_authorization != "Basic cGhhc2U2OnN0YWJsZQ==") { return 401; }
        return 200 "phase6 upstream\n";
    }
}
NGINX
}
