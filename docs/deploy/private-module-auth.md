# Building grasp-gitea with private-module authentication

> **No longer needed (2026-12-30).** Since `f0750b1` the bridge takes its event
> kind constants from `cascadia-go`, which is publicly readable, and no longer
> depends on the private `cascadia-nips` module. The image builds with no
> credential:
>
> ```sh
> docker build --build-arg BUILD_TAGS=full --build-arg PRIVATE_MODULE_AUTH=optional .
> ```
>
> That is what the release workflow (`.gitea/workflows/release-bridge.yml`)
> runs on every merge to `main`. The rest of this page describes the old
> recipe and applies only if a private module is added again.

`go.mod` pulls two modules from the sharegap forge:

- `git.sharegap.net/cascadia/cascadia-go`
- `git.sharegap.net/cascadia/cascadia-nips/generated/go`

On 2026-12-05, `cascadia-go` could be read anonymously, but `cascadia-nips`
could not. A clean-host `docker build` therefore still needs a credential.
The same applies to a local `go build`: set `GOPRIVATE=git.sharegap.net/*`
and configure a Git credential (for example `git credential-store`) for
`https://git.sharegap.net`. This document is the reproducible auth recipe for
Track B / operator rebuilds (the incident that filed
`grasp-gitea-clean-edge-build-private-module-auth-20260906`).

The Dockerfile expects a **BuildKit secret** named `git-credentials`
containing one line in the git credential-store format. The secret is
mounted only for the `go mod download` step and never persisted to a layer.
Git is configured for that step through an in-memory, read-only credential
helper: it reads the mounted credential for `get` requests and ignores
write/erase requests, so Git never tries to modify the secret mount.

The generated Go module is a subdirectory of the `cascadia-nips` repository.
Its Go import metadata maps
`git.sharegap.net/cascadia/cascadia-nips/generated/go` to the repository root
`git.sharegap.net/cascadia/cascadia-nips`, so the same host credential covers
both the root repository lookup and the generated subdirectory module.
The credential helper authenticates the Git fetch, not Go's earlier
`?go-get=1` metadata request. The metadata was served anonymously in the
2026-12-05 check; a forge policy change can independently break this recipe.

## One-time setup on the build host

1. Create a **read-only bot user** on `git.sharegap.net` with access to
   `cascadia/cascadia-go` and `cascadia/cascadia-nips`. Do not reuse an
   admin account; do not embed a human developer's PAT in shared build
   infrastructure.
2. Mint a Gitea Personal Access Token for that bot with `read:repository`
   scope.
3. Write the credential to a file readable only by the build user, e.g.:

    ```sh
    umask 077
    printf 'https://grasp-build-bot:%s@git.sharegap.net\n' "$TOKEN" \
      > "$HOME/.git-credentials"
    ```

   Do not write this into the repo, into build args, or into environment
   dumps. Rotate on any operator handoff.

## Building the release image

Use the Makefile target — it validates the credential file exists and passes
the correct BuildKit flags:

```sh
GRASP_IMAGE_TAG=nip34-live-$(git rev-parse --short HEAD)-full \
  make docker-build-full
```

The target fails closed with an actionable message if `.git-credentials`
is missing, empty, or inside the repository's Docker build context. Keep the
protected file outside the checkout. To point at a non-default credential
path:

```sh
GRASP_GIT_CREDENTIALS=/var/run/secrets/grasp/git-credentials \
  GRASP_IMAGE_TAG=nip34-live-$(git rev-parse --short HEAD)-full \
  make docker-build-full
```

For a direct build, first check that the credential file is nonempty and
outside the build context. The equivalent build flags are:

```sh
DOCKER_BUILDKIT=1 docker build \
  --secret id=git-credentials,src="$HOME/.git-credentials" \
  --build-arg BUILD_TAGS=full \
  -t grasp-bridge:nip34-live-$(git rev-parse --short HEAD)-full .
```

## CI and repository self-test

This repository has no checked-in hosted-runner workflow. Its containerized
CI entry point is `make selftest`, backed by `Dockerfile.selftest`. Configure
the CI secret manager to supply the credential as a protected **file-type**
secret, then pass only that file's path to Make:

```sh
GRASP_GIT_CREDENTIALS=/run/ci-secrets/grasp-git-credentials make selftest
```

`make selftest` validates that the file exists and passes it to the self-test
image build as the same `git-credentials` BuildKit secret. The Dockerfile
mounts it only while asserting `go mod tidy -diff` and running
`go mod download all`; it then runs tests with module network access disabled.
The subsequent test image does not contain the secret. CI must not convert
the credential to a build argument, environment value, command-line value,
or repository file. Both Make targets reject a credential file inside the
Docker build context, and `.dockerignore` excludes conventional credential
filenames as defense in depth.

CI jobs that build the release image use the same file-type protected input
with `GRASP_GIT_CREDENTIALS` and `make docker-build-full`.

## Docker Compose builds

The two root Compose examples and the E2E build configurations supply the
`git-credentials` build secret. The shared service fragment
`deploy/bridge-service.yml` does not declare the secret on its own. Set
`GRASP_GIT_CREDENTIALS` to a protected file outside the checkout before
building with one of the complete file sets.

`PRIVATE_MODULE_AUTH=optional` only skips the Dockerfile's credential
presence check; it does not skip private-module downloads or turn this
checkout into a public-only build.

## Verifying the built image does not leak the credential

A BuildKit secret mount is not itself a layer. The Dockerfile must not copy
it or echo it. Docker history can legitimately show the secret's name and
mount path; that is not evidence that the secret value was embedded. A grep
for the word `credential` cannot establish that the image is free of secrets.

## Failure modes

| Symptom | Cause | Fix |
|---|---|---|
| `exit code 78` from build with `private module auth is required` | `.git-credentials` file empty or missing | Provide the secret per steps above |
| `exit code 78` from `make selftest` | CI did not supply a non-empty protected credential file | Configure a file-type CI secret and set `GRASP_GIT_CREDENTIALS` to its path |
| `go: 403 Forbidden` from `git.sharegap.net/...` | Bot user lacks read access | Grant the bot user repo access on both cascadia-go and cascadia-nips |
| `fatal: could not read Username` mid-build | Read-only credential helper not configured for the download RUN | Confirm the Dockerfile exports `GIT_CONFIG_COUNT`, `GIT_CONFIG_KEY_0`, and `GIT_CONFIG_VALUE_0` when the secret is non-empty |
| Track B rollback with `grasp-gitea-clean-edge-build-private-module-auth-20260906` | Old build path assumed a host-level `.netrc` copied from a rollout folder | Use `make docker-build-full` from a clean checkout |
