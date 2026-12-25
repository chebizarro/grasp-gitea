# Private GRASP deployment assets

These files create a fresh GRASP-08 trust domain. They must never point at the
public bridge's SQLite, relay, repository or Gitea volumes.

The live pilot uses host loopback only:

- private Gitea: `127.0.0.1:3001`;
- private bridge/relay/full proxy: `127.0.0.1:18092`;
- a one-shot `storage-init` creates the private repository root before either service starts, so hydration is available before the first repository announcement;
- no published native Gitea, SSH, database or metrics port;
- an optional `private-edge-shim` binds only the existing nginx Docker-network gateway and forwards to the loopback bridge. Set `PRIVATE_NGINX_GATEWAY` to that gateway, `PRIVATE_EDGE_SHIM_PORT` if `18093` is occupied, and pin `NETSHOOT_IMAGE` by digest.

Generate `app.ini`, `bridge.env`, signer and password/token files directly on
the deployment host with owner-only modes. Do not commit them. Pin both images
by digest in the deployment host's `.env`. The public and operator nginx vhosts
are installed only after the loopback boundary and member/non-member checks
pass; the operator vhost additionally requires client-certificate validation. The public vhost must target only the edge shim, overwrite `X-Grasp-Public`, and clear `X-Grasp-Operator`; it must never route directly to private Gitea.

`bridge.env` must enable the full build and private profile:

- `EMBEDDED_RELAY=true`, `GRASP02_ENABLED=true`, `GRASP08_ENABLED=true`;
- `GRASP06_ENABLED=false`, `GITEA_FULL_PROXY_ENABLED=true`;
- explicit `GRASP_PRIVATE_MEMBERS`;
- `GRASP_PRIVATE_PUBLIC_ORIGIN=https://grasp-private.sharegap.net`;
- `LISTEN=127.0.0.1:18092`, `GITEA_URL=http://127.0.0.1:3001`;
- dedicated `GIT_BACKEND_USER`/password and service signer;
- explicit protected `wss://` values for `GRASP_CI_RELAYS` and
  `GRASP_PRIVATE_CI_BUNKER_RELAYS` before parity CI is enabled.
