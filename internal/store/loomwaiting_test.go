package store

import (
	"path/filepath"
	"testing"
	"time"
)

func TestWaitingLoomDispatchesKeepOnlyTheNewestCommitOfABranch(t *testing.T) {
	ctx := t.Context()
	st, err := Open(filepath.Join(t.TempDir(), "waiting.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Unix(1_800_000_000, 0).UTC()
	save := func(key, branch, commit string) {
		t.Helper()
		if err := st.SaveWaitingLoomDispatch(ctx, WaitingLoomDispatch{
			DispatchKey: key, Request: `{"k":"` + key + `"}`, Owner: "cascadia", RepoName: "repo",
			WorkflowPath: "ci.yml", Branch: branch, CommitSHA: commit,
		}, now); err != nil {
			t.Fatal(err)
		}
	}
	save("old", "task/a", "c1")
	save("other-branch", "task/b", "c1")
	save("new", "task/a", "c2") // replaces "old"
	save("new", "task/a", "c2") // saving again changes nothing

	due, err := st.ListDueWaitingLoomDispatches(ctx, now, 0)
	if err != nil || len(due) != 2 || due[0].DispatchKey != "new" && due[1].DispatchKey != "new" {
		t.Fatalf("waiting = %+v, %v", due, err)
	}
	if err := st.DeferWaitingLoomDispatch(ctx, "new", now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if due, _ = st.ListDueWaitingLoomDispatches(ctx, now, 0); len(due) != 1 || due[0].DispatchKey != "other-branch" {
		t.Fatalf("a deferred trigger was still due: %+v", due)
	}
	if due, _ = st.ListDueWaitingLoomDispatches(ctx, now.Add(time.Minute), 0); len(due) != 2 {
		t.Fatalf("deferred trigger never came due: %+v", due)
	}
	if err := st.SupersedeWaitingLoomDispatches(ctx, "cascadia", "repo", "ci.yml", "task/b", "c9"); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteWaitingLoomDispatch(ctx, "new"); err != nil {
		t.Fatal(err)
	}
	if due, _ = st.ListDueWaitingLoomDispatches(ctx, now.Add(time.Hour), 0); len(due) != 0 {
		t.Fatalf("waiting triggers left: %+v", due)
	}
}

func TestEarlierRepositoryStateIncludesReplacedStates(t *testing.T) {
	ctx := t.Context()
	st, err := Open(filepath.Join(t.TempDir(), "earlier.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	insert := func(id, coordinate string, kind int, created int64, phase string) {
		t.Helper()
		if _, err := st.db.ExecContext(ctx, `INSERT INTO repo_admission(event_id,coordinate,kind,created_at,raw_event,phase,disposition,received_at)
			VALUES (?,?,?,?,?,?,'listed',1)`, id, coordinate, kind, created, []byte(id), phase); err != nil {
			t.Fatal(err)
		}
	}
	insert("s1", "repo", 30618, 10, "suppressed")
	insert("s2", "repo", 30618, 20, "suppressed")
	insert("s3", "repo", 30618, 30, "active")
	insert("twin-b", "repo", 30618, 30, "active") // same second as s3; the greater id is the earlier
	insert("rejected", "repo", 30618, 25, "rejected")
	insert("announce", "repo", 30617, 29, "active")
	insert("elsewhere", "other", 30618, 29, "active")

	for id, want := range map[string]string{"s3": "twin-b", "twin-b": "s2", "s2": "s1", "s1": ""} {
		created := map[string]int64{"s1": 10, "s2": 20, "s3": 30, "twin-b": 30}[id]
		raw, tracked, err := st.EarlierRepositoryState(ctx, "repo", id, created)
		if err != nil || !tracked || string(raw) != want {
			t.Errorf("earlier than %s = %q tracked=%v err=%v, want %q", id, raw, tracked, err, want)
		}
	}
	if raw, tracked, err := st.EarlierRepositoryState(ctx, "repo", "unknown", 40); err != nil || tracked || raw != nil {
		t.Fatalf("an event the ledger does not hold was treated as tracked: %q %v %v", raw, tracked, err)
	}
}
