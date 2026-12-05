package graspci

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/rand"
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
)

// ActExecutor launches one generated workflow in a dedicated disposable lane.
// It never opens the legacy Hive-CI configuration or Docker's default context.
type ActExecutor struct{ dockerPath, configDir string }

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
	return &ActExecutor{dockerPath: docker, configDir: configDir}, nil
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
func (x *ActExecutor) Ready(ctx context.Context, l config.ActExecutorLane) error {
	if err := checkActSocket(l.RuntimeEndpoint); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if err := x.inspectImage(ctx, l); err != nil {
		return err
	}
	o, code, err := x.run(ctx, l, nil, []string{l.ActBinary, "--version"}, true, nil)
	if err != nil || code != 0 || strings.TrimSpace(string(o)) != "act version "+config.ActPinnedVersion {
		if err != nil {
			return fmt.Errorf("pinned act sandbox readiness: %w", err)
		}
		return fmt.Errorf("pinned act failed version or sandbox readiness check (exit %d)", code)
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
	return x.RunGuardedUnit(ctx, l, job, event, cell, source, nil, nil)
}

func actSecretValueValid(value []byte) bool {
	return len(value) > 0 && len(value) <= 8192 && !bytes.ContainsAny(value, "'\\\n\r\x00")
}

// ActLaunch wraps the actual process start, allowing a secret grant to be
// checked and consumed at the same boundary as the launcher receives stdin.
type ActLaunch func(context.Context, func() error) error

func (x *ActExecutor) RunGuardedUnit(ctx context.Context, l config.ActExecutorLane, job, event string, cell workflow.ActCell, source []byte, secrets map[string][]byte, launch ActLaunch) (ActInvocationEvidence, error) {
	if err := x.Ready(ctx, l); err != nil {
		return ActInvocationEvidence{}, err
	}
	manifest, err := cell.Manifest(job, event)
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
	const blockSize = 512
	packedSize := func(n int) int { return blockSize + ((n+blockSize-1)/blockSize)*blockSize }
	archiveBytes := 2*blockSize + packedSize(len(source)) + packedSize(len(manifest)) + packedSize(secretBytes)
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
	}{{"source.tar", source}, {"workflow.yml", manifest}, {"secrets.env", secretFile.Bytes()}} {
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
	workload := `cd /tmp && umask 077 && tar -xf - && mkdir home source && tar -xf source.tar -C source && cd source && test ! -e .actrc && test ! -L .actrc && exec env -i HOME=/tmp/home PATH=/usr/local/bin:/usr/bin:/bin "$1" "$2" -W /tmp/workflow.yml -P "$3=-self-hosted" --container-daemon-socket=- --no-cache-server --env-file=/dev/null --secret-file=/tmp/secrets.env --var-file=/dev/null --input-file=/dev/null --json -v --rm -j "$4"`
	o, code, err := x.run(ctx, l, bytes.NewReader(envelope.Bytes()), []string{"/bin/sh", "-c", workload, "act-lane", l.ActBinary, event, cell.Label, job}, false, launch)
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
	flags := []string{"run", "--name", name, "--pull=never", "--network=none", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--user=65534:65534", "--cpus", fmt.Sprintf("%d.%03d", r.CPUQuotaMillis/1000, r.CPUQuotaMillis%1000), "--memory", fmt.Sprintf("%dm", r.MemoryMiB), "--memory-swap", fmt.Sprintf("%dm", r.MemoryMiB), "--pids-limit", strconv.Itoa(r.PIDs), "--tmpfs", fmt.Sprintf("/tmp:rw,nosuid,nodev,exec,size=%dm,mode=1777", r.ScratchMiB), "--log-driver=none", "--init", "--interactive", "--entrypoint=/usr/bin/timeout"}
	if l.Isolation == "hardware-vm" {
		flags = append(flags, "--runtime=kata")
	}
	flags = append(flags, l.Image, "-k", "2", strconv.Itoa(r.TimeoutSeconds+10))
	cmd := x.docker(bound, l, append(flags, args...)...)
	var capture actOutputLimit
	keepOutput := false
	defer func() {
		if !keepOutput {
			clear(capture.buf.Bytes())
		}
	}()
	capture.max = r.OutputBytes
	cmd.Stdout = &capture
	var probeStderr actOutputLimit
	probeStderr.max = 4096
	cmd.Stderr = &capture
	if probe {
		cmd.Stderr = &probeStderr
	}
	cmd.Stdin = input
	var launchErr error
	if launch == nil {
		launchErr = cmd.Start()
	} else {
		launchErr = launch(bound, cmd.Start)
	}
	if cmd.Process == nil {
		if launchErr == nil {
			launchErr = errors.New("act launcher did not start a process")
		}
		return nil, 0, launchErr
	}
	runErr := cmd.Wait()
	runContextErr := bound.Err()
	teardown, stop := context.WithTimeout(context.Background(), 10*time.Second)
	defer stop()
	rm := x.docker(teardown, l, "rm", "--force", "--volumes", name)
	var cleanup actOutputLimit
	cleanup.max = 4096
	rm.Stdout = &cleanup
	rm.Stderr = &cleanup
	if err := rm.Run(); err != nil {
		// A created container is never auto-removed. An absent container is not
		// proof that an uncertain start was cancelled or cleaned up.
		return nil, 0, errors.New("act container cleanup could not be verified")
	}
	if launchErr != nil {
		clear(capture.buf.Bytes())
		return nil, 0, launchErr
	}
	if capture.exceeded {
		clear(capture.buf.Bytes())
		return nil, 0, errors.New("act evidence output overflow")
	}
	if runErr == nil {
		keepOutput = true
		return capture.buf.Bytes(), 0, nil
	}
	var ee *exec.ExitError
	if errors.As(runErr, &ee) {
		if ee.ExitCode() >= 0 {
			keepOutput = true
			return capture.buf.Bytes(), ee.ExitCode(), nil
		}
		if errors.Is(runContextErr, context.DeadlineExceeded) {
			return nil, -2, nil
		}
		if errors.Is(runContextErr, context.Canceled) {
			return nil, -1, nil
		}
	}
	return nil, 0, errors.New("act container did not produce an observed exit")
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
