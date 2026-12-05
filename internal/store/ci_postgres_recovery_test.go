package store

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"github.com/coder/websocket"
	relayclient "github.com/sharegap/grasp-gitea/internal/relay"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"fiatjaf.com/nostr"
)

func TestCISharedClaimAndRecovery(t *testing.T) {
	dsn := os.Getenv("GRASP_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GRASP_TEST_POSTGRES_DSN not set")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	schema := fmt.Sprintf("ci_recovery_%d_%d", os.Getpid(), time.Now().UnixNano())
	db, err := OpenPostgresInSchema(dsn, schema)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		defer db.Close()
		if err := db.DropSchema(context.Background(), schema); err != nil {
			t.Error(err)
		}
	})
	key := nostr.Generate()
	coordinator := key.Public().Hex()
	l, err := db.ParityCILedger(coordinator)
	if err != nil {
		t.Fatal(err)
	}
	run := ParityCIRun{RunID: coordinator, ClaimKey: "nip-c1:" + coordinator, Coordinate: "repo", Binding: `{"schema_version":1}`, Plan: `{"schema_version":1}`}
	if ok, err := l.Queue(ctx, run, nil); err != nil || !ok {
		t.Fatalf("queue %v %v", ok, err)
	}
	now := nostr.Timestamp(time.Now().Unix())
	common := nostr.Tags{{"a", "30617:" + coordinator + ":repo"}, {"c", strings.Repeat("a", 40)}, {"w", ".grasp/act/workflows/ci.yml", strings.Repeat("b", 64)}, {"o", "push"}, {"r", "refs/heads/main"}}
	job := nostr.Event{Kind: 9841, CreatedAt: now, Tags: append(append(nostr.Tags(nil), common...),
		nostr.Tag{"q", "39842:" + coordinator + ":" + run.RunID, "wss://repo.example/"}, nostr.Tag{"job", "job"},
		nostr.Tag{"conclusion", "startup_failure"}, nostr.Tag{"exec-termination", "not_started"})}
	if err := job.Sign(key); err != nil {
		t.Fatal(err)
	}
	jobRaw, err := json.Marshal(job)
	if err != nil {
		t.Fatal(err)
	}
	ev := nostr.Event{Kind: 9842, CreatedAt: now, Tags: append(append(nostr.Tags(nil), common...), nostr.Tag{"r", run.RunID},
		nostr.Tag{"conclusion", "startup_failure"}, nostr.Tag{"q", job.ID.Hex(), "wss://repo.example/", coordinator, "job", "startup_failure"})}
	if err := ev.Sign(key); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	frames := make(chan []byte, 2)
	socket := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer conn.CloseNow()
		_, frame, err := conn.Read(r.Context())
		if err != nil {
			return
		}
		select {
		case frames <- frame:
		default:
			t.Error("unexpected extra publication")
		}
		ack, _ := json.Marshal([]any{"OK", ev.ID.Hex(), true, ""})
		if err := conn.Write(r.Context(), websocket.MessageText, ack); err != nil {
			t.Error(err)
		}
		_, _, _ = conn.Read(r.Context())
	}))
	defer socket.Close()
	endpoint := "ws" + strings.TrimPrefix(socket.URL, "http")
	type worker struct {
		cmd   *exec.Cmd
		ready <-chan string
	}
	var started []*exec.Cmd
	t.Cleanup(func() {
		for _, cmd := range started {
			if cmd.ProcessState == nil {
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
			}
		}
	})
	start := func(phase string) worker {
		t.Helper()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestCIRecoveryProcess$")
		cmd.Env = append(os.Environ(), "GRASP_CI_RECOVERY_PHASE="+phase, "GRASP_CI_RECOVERY_SCHEMA="+schema, "GRASP_CI_RECOVERY_RUN="+run.RunID, "GRASP_CI_RECOVERY_PAYLOAD="+string(raw), "GRASP_CI_RECOVERY_RELAY="+endpoint, "GRASP_CI_RECOVERY_JOB="+string(jobRaw))
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		cmd.Stderr = os.Stderr
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		started = append(started, cmd)
		out := make(chan string, 1)
		go func() {
			scan := bufio.NewScanner(stdout)
			for scan.Scan() {
				if strings.HasPrefix(scan.Text(), "receipt:") {
					out <- strings.TrimPrefix(scan.Text(), "receipt:")
					return
				}
			}
			out <- "early-exit"
		}()
		return worker{cmd, out}
	}
	receipt := func(w worker) string {
		t.Helper()
		select {
		case x := <-w.ready:
			return x
		case <-ctx.Done():
			t.Fatal(ctx.Err())
			return ""
		}
	}
	kill := func(w worker) {
		t.Helper()
		if err := w.cmd.Process.Kill(); err != nil {
			t.Fatal(err)
		}
		if err := w.cmd.Wait(); err == nil {
			t.Fatal("expected killed process")
		}
	}
	a, b := start("claim"), start("claim")
	ra, rb := receipt(a), receipt(b)
	if !((ra == "won" && rb == "lost") || (ra == "lost" && rb == "won")) {
		t.Fatalf("claim results %q %q", ra, rb)
	}
	if ra == "won" {
		kill(a)
		if err := b.cmd.Wait(); err != nil {
			t.Fatal(err)
		}
	} else {
		kill(b)
		if err := a.cmd.Wait(); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.db.ExecContext(ctx, "UPDATE ci_runs SET lease_until=0 WHERE run_id=$1", run.RunID); err != nil {
		t.Fatal(err)
	}
	recover := start("result")
	if got := receipt(recover); got != "persisted" {
		t.Fatalf("persist result receipt: %q", got)
	}
	kill(recover)
	if _, err := db.db.ExecContext(ctx, "UPDATE ci_runs SET lease_until=0 WHERE run_id=$1", run.RunID); err != nil {
		t.Fatal(err)
	}
	signing := start("signature")
	if got := receipt(signing); got != "persisted" {
		t.Fatalf("persist signature: %q", got)
	}
	kill(signing)
	queued, err := l.DueRelayDeliveries(ctx, 8)
	if err != nil || len(queued) != 1 || !bytes.Equal(queued[0].Payload, raw) {
		t.Fatalf("outbox lost signed bytes: %d %v", len(queued), err)
	}
	afterOK := start("publish")
	if got := receipt(afterOK); got != "persisted" {
		t.Fatalf("relay OK before crash: %q", got)
	}
	kill(afterOK)
	ack := start("ack")
	if got := receipt(ack); got != "persisted" {
		t.Fatalf("persist ACK receipt: %q", got)
	}
	kill(ack)
	want := append(append([]byte(`["EVENT",`), raw...), ']')
	for i := 0; i < 2; i++ {
		select {
		case got := <-frames:
			if !bytes.Equal(got, want) {
				t.Fatal("retry did not replay exact event bytes")
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	queued, err = l.DueRelayDeliveries(ctx, 8)
	if err != nil || len(queued) != 0 {
		t.Fatalf("durably acknowledged row replayed: %d %v", len(queued), err)
	}
	r, ok, err := l.Run(ctx, run.RunID)
	if err != nil || !ok || r.State != "concluded" {
		t.Fatalf("terminal recovery state: %+v %t %v", r, ok, err)
	}
	if _, owned, err := l.Claim(ctx, run.RunID, r.Revision, time.Minute); err != nil || owned {
		t.Fatalf("duplicate launch after recovery: %v %v", owned, err)
	}
}

func TestCIRecoveryProcess(t *testing.T) {
	phase := os.Getenv("GRASP_CI_RECOVERY_PHASE")
	if phase == "" {
		return
	}
	ctx := t.Context()
	schema := os.Getenv("GRASP_CI_RECOVERY_SCHEMA")
	if schema == "" {
		t.Fatal("recovery subprocess requires a fixture schema")
	}
	db, err := OpenPostgresInSchema(os.Getenv("GRASP_TEST_POSTGRES_DSN"), schema)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	runID := os.Getenv("GRASP_CI_RECOVERY_RUN")
	l, err := db.ParityCILedger(runID)
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte(os.Getenv("GRASP_CI_RECOVERY_PAYLOAD"))
	var ev nostr.Event
	if err := json.Unmarshal(raw, &ev); err != nil {
		t.Fatal(err)
	}
	jobRaw := []byte(os.Getenv("GRASP_CI_RECOVERY_JOB"))
	var job nostr.Event
	if err := json.Unmarshal(jobRaw, &job); err != nil {
		t.Fatal(err)
	}
	if phase == "claim" {
		_, ok, err := l.Claim(ctx, runID, 0, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		if !ok {
			fmt.Println("receipt:lost")
			return
		}
		fmt.Println("receipt:won")
	} else {
		switch phase {
		case "result", "signature":
			r, ok, err := l.Run(ctx, runID)
			if err != nil || !ok {
				t.Fatalf("load %t %v", ok, err)
			}
			lease, ok, err := l.Recover(ctx, runID, r.Revision, time.Minute)
			if err != nil || !ok {
				t.Fatalf("observe %t %v", ok, err)
			}
			if phase == "result" {
				if err := l.RecordObservedJob(ctx, job.ID.Hex(), runID, "job", runID, "wss://repo.example/", jobRaw); err != nil {
					t.Fatal(err)
				}
			} else {
				var persisted []byte
				if err := db.db.QueryRowContext(ctx, "SELECT raw_event FROM ci_evidence WHERE event_id=$1", job.ID.Hex()).Scan(&persisted); err != nil || !bytes.Equal(jobRaw, persisted) {
					t.Fatalf("lost result receipt: %v", err)
				}
				ok, err = l.Conclude(ctx, lease, "startup_failure", []ParityCIPublish{{EventID: ev.ID.Hex(), Destination: os.Getenv("GRASP_CI_RECOVERY_RELAY"), Payload: raw}})
				if err != nil || !ok {
					t.Fatalf("conclude %t %v", ok, err)
				}
			}
		case "publish", "ack":
			due, err := l.DueRelayDeliveries(ctx, 8)
			if err != nil || len(due) != 1 || !bytes.Equal(raw, due[0].Payload) {
				t.Fatalf("stored delivery %d %v", len(due), err)
			}
			client, err := relayclient.NewClientForEndpoint(due[0].Destination, http.DefaultTransport, nil)
			if err != nil {
				t.Fatal(err)
			}
			session, err := client.Connect(ctx, due[0].Destination)
			if err != nil {
				t.Fatal(err)
			}
			frame, err := session.PublishSignedJSON(ctx, due[0].Payload)
			session.Close()
			if err != nil || !frame.OK {
				t.Fatalf("publish ACK %t %v", frame.OK, err)
			}
			if phase == "ack" {
				ok, err := l.AckRelayDelivery(ctx, due[0])
				if err != nil || !ok {
					t.Fatalf("record ACK %t %v", ok, err)
				}
			}
		default:
			t.Fatal("unknown subprocess phase")
		}
		fmt.Println("receipt:persisted")
	}
	// Parent drives process death after the durable transition receipt.
	_, _ = os.Stdin.Read(make([]byte, 1))
	<-ctx.Done()
}
