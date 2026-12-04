# GRASP-05 archive admission

Enable `GRASP05_ENABLED` with `GRASP02_ENABLED` on a `full` embedded-relay build. NIP-11 lists GRASP-05 only while the GRASP-02 live, retained, and Git paths are ready. `GRASP05_ARCHIVE_MODE` is a legacy parsed setting with no runtime effect. It does not advertise GRASP-05 or archive a repository when a replacement announcement removes this service.

- `GRASP_ARCHIVE_WHITELIST`: comma-separated `npub`, `npub/identifier`, or exact identifier matches.
- `GRASP_ARCHIVE_SERVICES`: comma-separated bare DNS hostnames, matched against the normalized hostname of an announcement's HTTP(S) clone URLs. A hostname match does not bypass the Git fetcher's outbound policy.
- `GRASP_ARCHIVE_ALL`: mirror any otherwise eligible repository; off by default. This can significantly increase disk and bandwidth use.
- `GRASP_REPO_BLACKLIST`: same match forms as the archive whitelist; overrides all dispositions. `GRASP_REPO_WHITELIST`, if configured, limits eligible coordinates and does not itself grant admission.
- `GRASP_ARCHIVE_READ_ONLY`: on by default. It blocks human writes to archive-only repositories without blocking bridge reconciliation; it does not make an archive-only held announcement eligible for anonymous first-push staging.

For live policy, use the policy file's `archive` object with `blacklist`, `whitelist`, and `services` arrays. An explicit empty object clears the persisted lists; if the object is omitted, startup environment settings supply the lists. Use canonical `npub` encodings and lowercase hostnames without a trailing dot in the file. Reload using the bridge's existing SIGHUP mechanism. Blacklisting hides currently admitted content and retires its sync scope without deleting the Git repository or relay events. A later qualifying listed replacement commits its new disposition together with admission. The profile switches, archive-all and read-only setting are boot-only.

Keep the `<DB_PATH>.archive-placements` directory with the bridge database. A marker guards a physical native name until the mapping and hook are written. If Gitea creation has an unknown outcome and there is no durable mapping, the bridge leaves the guard in place rather than adopting an unknown repository. Check Gitea ownership and the admission journal before manually resolving such a placement.

Expose native Gitea HTTP/API traffic through the bridge's full proxy, not through an independent ingress to the backend. The proxy applies the Git and repository mutation guards; a direct Gitea web/API listener or arbitrary filesystem access is outside that boundary. Install the matching pre-receive binary on Gitea, with `GRASP_HOOK_ADMIN_URL` and `GRASP_HOOK_ADMIN_TOKEN_FILE` available to the hook just as for proposed state. With GRASP-05 on, pushes fail closed if the hook cannot check current access. Keep the admin credential private and do not put an unauthenticated gateway between the hook and the bridge.
