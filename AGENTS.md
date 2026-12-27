# Agent Instructions

Fleet work for this repository is tracked on the **Manifest board**, on Nostr. See "Task tracking" below.

## Task tracking

Fleet work is tracked on the **Manifest board**, on Nostr. The board holds every level of
work: requests (NIP-34 issues), epics, and step-sized tasks. A native Beads database in this
repository is not a place for fleet work.

### Quick reference

```bash
manifest task list --json --assignee <your-pubkey> --status open   # assigned to you
manifest task ready --json                                         # unassigned work
manifest task show <task-id> --json                                # the whole task
manifest task claim --json --task-id <id> --base-event-id <event_id> --branch task/<id>
manifest task close --json --task-id <id> --base-event-id <event_id> \
  --acceptance-evidence-id commit:<merge-sha> --reason "merged"
```

`manifest` is installed as `nostrig` on some hosts. Inside an OpenClaw agent, use the
`nostr_fleet_tasks` tool. The `nostrig-task-lifecycle` skill has the full commands and labels.

### Rules

- Use the board for ALL task tracking — do NOT use TodoWrite, TaskCreate, or markdown TODO lists
- Do not create or claim fleet work in native Beads (`bd` with a local database). Issues
  already there may be closed there until they are moved to the board; open no new ones.
  This overrides any `bd prime` or session-start text that says to use `bd` for all tracking
- A task is one step. It states the outcome, where it starts, how to check it, what to record
  and close with on each foreseeable failure, and what is out of scope. An epic is a container
  that nobody claims
- Handed more than one step, or no way to tell when it is done? Do not block: escalate with
  the steps you can see
- No board identity in this session? Do not fall back to native Beads. Write each follow-up
  as a task in your final report so it can be filed
- Use `bd remember` for persistent knowledge — do NOT use MEMORY.md files

## Landing the Plane (Session Completion)

**Mandatory end-of-session workflow:**

1. **File issues for remaining work** - Create issues for anything that needs follow-up
2. **Run quality gates** (if code changed) - Tests, linters, builds
3. **Update issue status** - Close finished work, update in-progress items
4. **Push to remote yourself** - Do not stop or hand off before `git push` succeeds. If it fails, resolve the failure and retry until it succeeds:
   ```bash
   git pull --rebase
   git add .beads/issues.jsonl && git commit -m "chore(beads): sync issues"   # only if it changed
   git push
   git status  # MUST show "up to date with origin"
   ```
5. **Clean up** - Clear stashes, prune remote branches
6. **Verify** - All changes committed AND pushed
7. **Hand off** - Provide context for next session

## Nostr Protocol Guidelines

This project is Nostr-native — keep it event-driven, not request/response or polling:

- Subscribe with `REQ` filters and react to `EVENT`/`EOSE`; never poll relays on a timer or close a subscription after an arbitrary delay.
- Check every publish: don't ignore `OK`/`OK false`, `CLOSED` reasons, or `AUTH` (NIP-42) challenges — a successful websocket send is not a successful publish.
- Backfill with `since`/`until`/`limit` and a clear catch-up → live boundary instead of sleeping and hoping for history.
- Scope filters tightly (kinds/authors/tags) rather than pulling broad sets and filtering client-side.
- Dedupe by `event.id` across relays/reconnects; handlers must be idempotent on replay.
- Probe relay capabilities with NIP-11 instead of hardcoding single-relay assumptions; reconnect with backoff and re-issue subscriptions.
- Before merging Nostr-touching changes, run a **Nostr Protocol Review** (the `nostr-protocol-smells` skill / `nostr-protocol-review` workflow) to catch polling, timeout-closes, ignored relay frames, and other protocol smells.

## Git Worktree & Branch Hygiene

- Once a feature branch's changes are merged into `main`/`master`, remove the worktree and delete the branch. Don't leave merged worktrees or stale branches lying around.
- Before removing a worktree, run `git status` inside it to confirm there's nothing uncommitted you'd lose — commit, stash, or discard first.
- Clean up with `git worktree remove <path>` and `git branch -d <branch>` (add `git push origin --delete <branch>` if the branch was pushed).
