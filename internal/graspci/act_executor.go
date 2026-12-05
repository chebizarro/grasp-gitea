package graspci

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sharegap/grasp-gitea/internal/config"
	"github.com/sharegap/grasp-gitea/internal/graspci/workflow"
	"github.com/sharegap/grasp-gitea/internal/store"
)

// ActExecutor launches one generated workflow in a dedicated disposable lane.
// It never opens the legacy Hive-CI configuration or Docker's default context.
type ActExecutor struct {
	dockerPath, configDir string
	readyMu               sync.Mutex
	readyEngines          map[config.ActExecutorLane]string
}

func NewActExecutor() (*ActExecutor, error) {
	docker, err := exec.LookPath("docker")
	if err != nil {
		return nil, errors.New("act executor requires the Docker CLI")
	}
	if !filepath.IsAbs(docker) {
		return nil, errors.New("act executor requires an absolute Docker CLI path")
	}
	configDir, err := os.MkdirTemp("", "grasp-act-client-")
	if err != nil {
		return nil, err
	}
	return &ActExecutor{dockerPath: docker, configDir: configDir, readyEngines: map[config.ActExecutorLane]string{}}, nil
}

// Close removes the empty Docker client config after all owned calls finish.
func (x *ActExecutor) Close() error { return os.Remove(x.configDir) }

func (x *ActExecutor) docker(ctx context.Context, l config.ActExecutorLane, args ...string) *exec.Cmd {
	c := exec.CommandContext(ctx, x.dockerPath, append([]string{"--config", x.configDir, "--host", l.RuntimeEndpoint}, args...)...)
	c.Env = []string{"PATH=/usr/local/bin:/usr/bin:/bin", "HOME=/nonexistent"}
	c.WaitDelay = 5 * time.Second
	return c
}

func checkActSocket(endpoint string) error {
	socket := strings.TrimPrefix(endpoint, "unix://")
	real, err := filepath.EvalSymlinks(socket)
	if err != nil || !strings.HasPrefix(real, config.ActRuntimeSocketDir+"/") || filepath.Base(real) == "docker.sock" {
		return errors.New("act runtime endpoint is not a dedicated lane socket")
	}
	st, err := os.Stat(real)
	if err != nil || st.Mode()&os.ModeSocket == 0 {
		return errors.New("act runtime endpoint is not a socket")
	}
	for _, p := range []string{"/var/run/docker.sock", "/run/docker.sock", "/run/podman/podman.sock", filepath.Join(os.Getenv("HOME"), ".docker/run/docker.sock"), fmt.Sprintf("/run/user/%d/docker.sock", os.Geteuid())} {
		if common, e := os.Stat(p); e == nil && os.SameFile(st, common) {
			return errors.New("act runtime aliases a shared socket")
		}
	}
	return nil
}

// Ready checks the actual pinned image by starting its act executable with
// the same isolation and resource options as a real invocation. Registry
// access is left to the operator; the bridge never pulls or uses credentials.
func (x *ActExecutor) Ready(ctx context.Context, l config.ActExecutorLane) (resultErr error) {
	var engine string
	defer func() {
		x.readyMu.Lock()
		defer x.readyMu.Unlock()
		if resultErr != nil {
			delete(x.readyEngines, l)
		} else {
			x.readyEngines[l] = engine
		}
	}()
	if err := checkActSocket(l.RuntimeEndpoint); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	var err error
	engine, err = x.checkDedicatedEngine(ctx, l)
	if err != nil {
		return err
	}
	if err := x.inspectImage(ctx, l); err != nil {
		return err
	}
	o, code, err := x.run(ctx, l, nil, []string{l.ActBinary, "--version"}, true, ActLaunch{engine: engine})
	if err != nil || code != 0 || strings.TrimSpace(string(o)) != "act version "+config.ActPinnedVersion {
		if err != nil {
			return fmt.Errorf("pinned act sandbox readiness: %w", err)
		}
		return fmt.Errorf("pinned act failed version or sandbox readiness check (exit %d)", code)
	}
	plan, err := workflow.ParseAct([]byte("on: push\njobs:\n  probe:\n    runs-on: grasp-probe\n    steps:\n      - run: test \"$(id -u)\" = 65534 && test ! -S /var/run/docker.sock && test ! -w /proc/1/fd/1 && test ! -w \"$GITHUB_ENV\"\n"))
	if err != nil {
		return err
	}
	var empty bytes.Buffer
	if err := tar.NewWriter(&empty).Close(); err != nil {
		return err
	}
	result, err := x.runUnit(ctx, l, "probe", "push", plan.Jobs[0].Cells[0], empty.Bytes(), nil, ActLaunch{engine: engine})
	if err != nil || result.Conclusion != "success" {
		return fmt.Errorf("pinned act cannot execute readiness job: %w", errors.Join(err, errors.New("readiness job did not succeed")))
	}
	return nil
}

func (x *ActExecutor) checkDedicatedEngine(ctx context.Context, l config.ActExecutorLane) (string, error) {
	id, err := x.engineID(ctx, l)
	if err != nil {
		return "", err
	}
	for _, socket := range []string{"/var/run/docker.sock", "/run/docker.sock"} {
		if _, err := os.Stat(socket); err == nil {
			if shared, err := x.engineID(ctx, config.ActExecutorLane{RuntimeEndpoint: "unix://" + socket}); err == nil && shared == id {
				return "", errors.New("act lane reaches the default engine")
			}
		}
	}
	var out actOutputLimit
	out.max = 64 << 10
	cmd := x.docker(ctx, l, "container", "ls", "-a", "--format", "{{.Names}}")
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil || out.exceeded {
		return "", errors.New("cannot inspect act engine inventory")
	}
	return id, validateActEngineInventory(out.buf.String())
}

func validateActEngineInventory(names string) error {
	for _, name := range strings.Fields(strings.ToLower(names)) {
		if strings.Contains(name, "gitea") || strings.Contains(name, "grasp-bridge") {
			return errors.New("act engine hosts bridge or Gitea containers")
		}
	}
	return nil
}

func (x *ActExecutor) inspectImage(ctx context.Context, l config.ActExecutorLane) error {
	inspect := x.docker(ctx, l, "image", "inspect", "--format", "{{len .Config.Volumes}}", l.Image)
	var volumes actOutputLimit
	volumes.max = 128
	inspect.Stdout = &volumes
	if err := inspect.Run(); err != nil || volumes.exceeded || strings.TrimSpace(volumes.buf.String()) != "0" {
		return errors.New("dedicated runtime unavailable, pinned image not preloaded, or image declares writable volumes")
	}
	return nil
}

// RunUnit consumes a credential-free archive of the admitted commit. The
// archive is copied into ephemeral scratch, never mounted from the host.
func (x *ActExecutor) RunUnit(ctx context.Context, l config.ActExecutorLane, job, event string, cell workflow.ActCell, source []byte) (ActInvocationEvidence, error) {
	return x.RunGuardedUnit(ctx, l, job, event, cell, source, nil, ActLaunch{})
}

func actSecretValueValid(value []byte) bool {
	return len(value) > 0 && len(value) <= 8192 && !bytes.ContainsAny(value, "'\\\n\r\x00")
}

// ActLaunch wraps the actual process start, allowing a secret grant to be
// checked and consumed at the same boundary as the launcher receives stdin.
type ActLaunch struct {
	Ledger, RunID string
	engine        string
	Execution     ActExecutionContext
	Stage         func(context.Context, store.ActSandbox) error
	Prepared      func(context.Context, store.ActSandbox) error
	Start         func(context.Context, func() error) error
	Clear         func(context.Context) error
}

type ActExecutionContext struct{ SHA, Ref, Activity string }

func (c ActExecutionContext) eventPayload(event string) ([]byte, error) {
	payload := map[string]any{"ref": c.Ref, "after": c.SHA, "deleted": false}
	if c.Activity != "" {
		payload["action"] = c.Activity
	}
	switch event {
	case "pull_request":
		payload["pull_request"] = map[string]any{"base": map[string]string{"ref": strings.TrimPrefix(c.Ref, "refs/heads/")}, "head": map[string]string{"sha": c.SHA}}
	case "release":
		payload["release"] = map[string]string{"tag_name": strings.TrimPrefix(c.Ref, "refs/tags/")}
	}
	return json.Marshal(payload)
}

func (x *ActExecutor) RunGuardedUnit(ctx context.Context, l config.ActExecutorLane, job, event string, cell workflow.ActCell, source []byte, secrets map[string][]byte, launch ActLaunch) (ActInvocationEvidence, error) {
	if err := checkActSocket(l.RuntimeEndpoint); err != nil {
		return ActInvocationEvidence{}, err
	}
	x.readyMu.Lock()
	launch.engine = x.readyEngines[l]
	x.readyMu.Unlock()
	if launch.engine == "" {
		return ActInvocationEvidence{}, errors.New("act lane has no qualified engine")
	}
	return x.runUnit(ctx, l, job, event, cell, source, secrets, launch)
}

func (x *ActExecutor) runUnit(ctx context.Context, l config.ActExecutorLane, job, event string, cell workflow.ActCell, source []byte, secrets map[string][]byte, launch ActLaunch) (ActInvocationEvidence, error) {
	manifest, err := cell.IsolatedManifest(job, event)
	if err != nil {
		return ActInvocationEvidence{}, err
	}
	names := cell.SecretNames()
	secretBytes := 0
	for _, name := range names {
		value, ok := secrets[name]
		if !ok || !actSecretValueValid(value) {
			return ActInvocationEvidence{}, errors.New("act secret cannot be represented safely")
		}
		secretBytes += len(name) + len(value) + 4 // =, two quotes, and newline
	}
	if launch.Stage != nil && (launch.Execution.SHA == "" || launch.Execution.Ref == "") {
		return ActInvocationEvidence{}, errors.New("act execution lacks verified commit or ref")
	}
	payload, err := launch.Execution.eventPayload(event)
	if err != nil {
		return ActInvocationEvidence{}, err
	}
	const blockSize = 512
	packedSize := func(n int) int { return blockSize + ((n+blockSize-1)/blockSize)*blockSize }
	archiveBytes := 2*blockSize + packedSize(len(source)) + packedSize(len(manifest)) + packedSize(secretBytes) + packedSize(len(payload))
	if int64(archiveBytes) > int64(l.Resources.ScratchMiB)<<19 {
		return ActInvocationEvidence{}, errors.New("act snapshot exceeds lane input budget")
	}
	// Allocate both backing arrays before copying plaintext, so growing a
	// buffer cannot strand a previous secret-bearing heap allocation.
	var secretFile bytes.Buffer
	secretFile.Grow(secretBytes)
	defer func() { clear(secretFile.Bytes()) }()
	for _, name := range names {
		value := secrets[name]
		secretFile.WriteString(name + "='")
		secretFile.Write(value)
		secretFile.WriteString("'\n")
	}
	var envelope bytes.Buffer
	envelope.Grow(archiveBytes)
	defer func() { clear(envelope.Bytes()) }()
	tw := tar.NewWriter(&envelope)
	for _, file := range []struct {
		name string
		data []byte
	}{{"source.tar", source}, {"workflow.yml", manifest}, {"secrets.env", secretFile.Bytes()}, {"event.json", payload}} {
		if err := tw.WriteHeader(&tar.Header{Name: file.name, Mode: 0600, Size: int64(len(file.data)), Format: tar.FormatUSTAR}); err != nil {
			return ActInvocationEvidence{}, err
		}
		if _, err := tw.Write(file.data); err != nil {
			return ActInvocationEvidence{}, err
		}
	}
	if err := tw.Close(); err != nil {
		return ActInvocationEvidence{}, err
	}
	// timeout inside the lane also covers bridge loss; normal cancellation
	// removes the exact container and waits for the attached process to reap.
	workload := `umask 022 && mkdir /tmp/control /tmp/source && cd /tmp/control && tar -xf - && printf 'GRASP_ACT_INPUT_ACCEPTED\n' && mkdir home && chmod 0644 source.tar && chmod 1777 /tmp/source && /usr/bin/setpriv --reuid=65534 --regid=65534 --clear-groups --no-new-privs tar -xf source.tar -C /tmp/source && cd /tmp/source && test ! -e .actrc && test ! -L .actrc && exec env -i HOME=/tmp/control/home PATH=/usr/local/bin:/usr/bin:/bin "$1" "$2" -W /tmp/control/workflow.yml -P "$3=-self-hosted" --container-daemon-socket=- --no-cache-server --env-file=/dev/null --secret-file=/tmp/control/secrets.env --var-file=/dev/null --input-file=/dev/null --eventpath=/tmp/control/event.json --env "SHA_REF=$5" --env "GITHUB_REF=$6" --json --rm -j "$4"`
	o, code, err := x.run(ctx, l, bytes.NewReader(envelope.Bytes()), []string{"/bin/sh", "-c", workload, "act-lane", l.ActBinary, event, cell.Label, job, launch.Execution.SHA, launch.Execution.Ref}, false, launch)
	if err != nil {
		return ActInvocationEvidence{}, err
	}
	defer clear(o)
	switch code {
	case -1:
		return ActInvocationEvidence{Job: job, Matrix: cell.Matrix, Conclusion: "cancelled"}, nil
	case -2, 124:
		return ActInvocationEvidence{Job: job, Matrix: cell.Matrix, Conclusion: "timed_out"}, nil
	default:
		return ParseActInvocationEvidence(o, code, job, cell.Matrix)
	}
}

func (x *ActExecutor) run(ctx context.Context, l config.ActExecutorLane, input io.Reader, args []string, probe bool, launch ActLaunch) ([]byte, int, error) {
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}
	r := l.Resources
	name := "grasp-act-" + strings.ToLower(rand.Text())
	bound, cancel := context.WithTimeout(ctx, time.Duration(r.TimeoutSeconds)*time.Second)
	defer cancel()
	engine, err := x.engineID(bound, l)
	if err != nil {
		return nil, 0, err
	}
	if engine != launch.engine {
		return nil, 0, errors.New("act engine changed since its readiness probe")
	}
	if launch.Ledger == "" {
		launch.Ledger = "standalone-probe"
	}
	if launch.RunID == "" {
		launch.RunID = name
	}
	sandbox := store.ActSandbox{Name: name, Engine: engine, Endpoint: l.RuntimeEndpoint, Ledger: launch.Ledger, RunID: launch.RunID}
	if launch.Stage != nil {
		if err := launch.Stage(bound, sandbox); err != nil {
			return nil, 0, err
		}
	}
	flags := []string{"create", "--name", name, "--label", "org.grasp.act-ledger=" + sandbox.Ledger, "--label", "org.grasp.act-run=" + sandbox.RunID, "--pull=never", "--network=none", "--read-only", "--cap-drop=ALL", "--cap-add=SETUID", "--cap-add=SETGID", "--security-opt=no-new-privileges", "--user=0:0", "--cpus", fmt.Sprintf("%d.%03d", r.CPUQuotaMillis/1000, r.CPUQuotaMillis%1000), "--memory", fmt.Sprintf("%dm", r.MemoryMiB), "--memory-swap", fmt.Sprintf("%dm", r.MemoryMiB), "--pids-limit", strconv.Itoa(r.PIDs), "--tmpfs", fmt.Sprintf("/tmp:rw,nosuid,nodev,exec,size=%dm,mode=1777", r.ScratchMiB), "--log-driver=none", "--init", "--interactive", "--entrypoint=/usr/bin/timeout"}
	if l.Isolation == "hardware-vm" {
		flags = append(flags, "--runtime=kata")
	}
	flags = append(flags, l.Image, "-k", "2", strconv.Itoa(r.TimeoutSeconds+10))
	if err := x.docker(bound, l, append(flags, args...)...).Run(); err != nil {
		if cleanupErr := x.cleanup(ctx, sandbox, launch.Clear); cleanupErr != nil {
			return nil, 0, cleanupErr
		}
		return nil, 0, errors.New("act inert sandbox preparation failed")
	}
	sandbox.Prepared = true
	if launch.Prepared != nil {
		if err := launch.Prepared(bound, sandbox); err != nil {
			if cleanErr := x.cleanup(ctx, sandbox, launch.Clear); cleanErr != nil {
				return nil, 0, cleanErr
			}
			return nil, 0, err
		}
	}
	cmd := x.docker(bound, l, "start", "--attach", "--interactive", name)
	var capture actOutputLimit
	keepOutput := false
	defer func() {
		if !keepOutput {
			clear(capture.buf.Bytes())
		}
	}()
	capture.max = r.OutputBytes
	capture.buf.Grow(r.OutputBytes)
	ack := &actHandoffOutput{next: &capture, accepted: make(chan struct{})}
	cmd.Stdout = ack
	var probeStderr actOutputLimit
	probeStderr.max = 4096
	cmd.Stderr = &capture
	if probe {
		cmd.Stdout = &capture
		cmd.Stderr = &probeStderr
	}
	cmd.Stdin = input
	var launchErr error
	start := func() error {
		if now, err := x.engineID(bound, l); err != nil || now != sandbox.Engine {
			return errors.New("act engine changed at sandbox handoff")
		}
		if err := cmd.Start(); err != nil {
			return err
		}
		if probe {
			return nil
		}
		watchdog, stop := context.WithTimeout(bound, 15*time.Second)
		defer stop()
		select {
		case <-ack.accepted:
			return nil
		case <-watchdog.Done():
			return errors.New("act sandbox handoff not confirmed")
		}
	}
	if launch.Start == nil {
		launchErr = start()
	} else {
		launchErr = launch.Start(bound, start)
	}
	if launchErr != nil {
		cancel()
	}
	if cmd.Process == nil {
		if err := x.cleanup(ctx, sandbox, launch.Clear); err != nil {
			return nil, 0, err
		}
		if launchErr == nil {
			launchErr = errors.New("act sandbox was not started")
		}
		return nil, 0, launchErr
	}
	runErr := cmd.Wait()
	runContextErr := bound.Err()
	var daemonCode int
	var daemonErr error
	if launchErr == nil && runContextErr == nil {
		daemonCode, daemonErr = x.sandboxExit(bound, l, sandbox)
	}
	if err := x.cleanup(ctx, sandbox, launch.Clear); err != nil {
		return nil, 0, err
	}
	if launchErr != nil {
		clear(capture.buf.Bytes())
		return nil, 0, launchErr
	}
	if runContextErr != nil && runErr != nil {
		if errors.Is(runContextErr, context.DeadlineExceeded) {
			return nil, -2, nil
		}
		if errors.Is(runContextErr, context.Canceled) {
			return nil, -1, nil
		}
	}
	if daemonErr != nil || runContextErr != nil {
		return nil, 0, errors.New("act engine did not report an observed exit")
	}
	var ee *exec.ExitError
	if (runErr == nil && daemonCode != 0) || (runErr != nil && (!errors.As(runErr, &ee) || ee.ExitCode() != daemonCode)) {
		return nil, 0, errors.New("act engine and launcher exit disagree")
	}
	if capture.exceeded {
		return nil, 0, errors.New("act evidence output overflow")
	}
	keepOutput = true
	return capture.buf.Bytes(), daemonCode, nil
}

const actHandoffMarker = "GRASP_ACT_INPUT_ACCEPTED\n"

type actHandoffOutput struct {
	next     io.Writer
	accepted chan struct{}
	prefix   [len(actHandoffMarker)]byte
	n        int
	checked  bool
}

func (w *actHandoffOutput) Write(p []byte) (int, error) {
	n := len(p)
	if w.checked {
		return w.next.Write(p)
	}
	k := copy(w.prefix[w.n:], p)
	w.n += k
	if w.n < len(w.prefix) {
		return n, nil
	}
	w.checked = true
	if string(w.prefix[:]) == actHandoffMarker {
		close(w.accepted)
	} else {
		_, _ = w.next.Write(w.prefix[:])
	}
	_, err := w.next.Write(p[k:])
	return n, err
}

func (x *ActExecutor) engineID(ctx context.Context, l config.ActExecutorLane) (string, error) {
	var out actOutputLimit
	out.max = 256
	cmd := x.docker(ctx, l, "info", "--format", "{{.ID}}")
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil || out.exceeded {
		return "", errors.New("act engine identity unavailable")
	}
	id := strings.TrimSpace(out.buf.String())
	if id == "" || strings.ContainsAny(id, " \t\r\n") {
		return "", errors.New("invalid act engine identity")
	}
	return id, nil
}
func (x *ActExecutor) cleanup(ctx context.Context, s store.ActSandbox, clearRecord func(context.Context) error) error {
	clean, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if err := x.ReapSandbox(clean, s); err != nil {
		return err
	}
	if clearRecord != nil {
		return clearRecord(clean)
	}
	return nil
}

func (x *ActExecutor) sandboxExit(ctx context.Context, l config.ActExecutorLane, s store.ActSandbox) (int, error) {
	if id, err := x.engineID(ctx, l); err != nil || id != s.Engine {
		return 0, errors.New("act engine changed at exit")
	}
	cmd := x.docker(ctx, l, "container", "inspect", "--format", `{{.State.Status}} {{.State.ExitCode}} {{index .Config.Labels "org.grasp.act-ledger"}} {{index .Config.Labels "org.grasp.act-run"}}`, s.Name)
	var out actOutputLimit
	out.max = 512
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil || out.exceeded {
		return 0, errors.New("act sandbox exit unavailable")
	}
	fields := strings.Fields(out.buf.String())
	if len(fields) != 4 || fields[0] != "exited" || fields[2] != s.Ledger || fields[3] != s.RunID {
		return 0, errors.New("act sandbox exit not bound to launch")
	}
	return strconv.Atoi(fields[1])
}

func (x *ActExecutor) ReapSandbox(ctx context.Context, s store.ActSandbox) error {
	l := config.ActExecutorLane{RuntimeEndpoint: s.Endpoint}
	if err := checkActSocket(s.Endpoint); err != nil {
		return err
	}
	if engine, err := x.engineID(ctx, l); err != nil || engine != s.Engine {
		return errors.New("act sandbox engine identity changed")
	}
	inspect := func() (string, bool, error) {
		cmd := x.docker(ctx, l, "container", "inspect", "--format", `{{.Id}} {{index .Config.Labels "org.grasp.act-ledger"}} {{index .Config.Labels "org.grasp.act-run"}}`, s.Name)
		var out, errOut actOutputLimit
		out.max = 512
		errOut.max = 512
		cmd.Stdout = &out
		cmd.Stderr = &errOut
		if err := cmd.Run(); err != nil {
			if strings.Contains(errOut.buf.String(), "No such container:") || strings.Contains(errOut.buf.String(), "No such object:") {
				return "", false, nil
			}
			return "", false, errors.New("act sandbox could not be inspected")
		}
		return strings.TrimSpace(out.buf.String()), true, nil
	}
	labels, exists, err := inspect()
	if err != nil {
		return err
	}
	if !exists {
		if !s.Prepared {
			return errors.New("act sandbox create is ambiguous; retaining recovery identity")
		}
		return nil
	}
	fields := strings.Fields(labels)
	if len(fields) != 3 || fields[1] != s.Ledger || fields[2] != s.RunID {
		return errors.New("act sandbox labels do not match ledger owner")
	}
	if err := x.docker(ctx, l, "rm", "--force", "--volumes", fields[0]).Run(); err != nil {
		return errors.New("act sandbox removal failed")
	}
	if _, exists, err := inspect(); err != nil || exists {
		return errors.New("act sandbox teardown could not be verified")
	}
	return nil
}

type actOutputLimit struct {
	mu       sync.Mutex
	buf      bytes.Buffer
	max      int
	exceeded bool
}

func (w *actOutputLimit) Write(b []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(b) > w.max-w.buf.Len() {
		w.exceeded = true
		return len(b), nil
	}
	_, _ = w.buf.Write(b)
	return len(b), nil
}
