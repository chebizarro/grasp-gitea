package proactivesync

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"os/exec"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

const gitAdvertisementLimit = 16 << 20
const gitOutputLimit = 1 << 20
const gitErrorLimit = 4 << 20

var errGitOutputLimit = errors.New("hydration git output truncated")
var errGitIdle = errors.New("hydration git process inactive")

type gitCapture struct {
	bytes.Buffer
	cap       int
	truncated bool
	activity  chan<- struct{}
	size      *atomic.Int64
}

func (b *gitCapture) Write(p []byte) (int, error) {
	n := min(len(p), b.cap-b.Len())
	_, _ = b.Buffer.Write(p[:n])
	b.truncated = b.truncated || n < len(p)
	b.size.Add(int64(len(p)))
	select {
	case b.activity <- struct{}{}:
	default:
	}
	return len(p), nil
}

// The working directory is a bridge-owned scratch directory, never an
// untrusted checkout. Do not inherit system/global Git config, credentials,
// proxies, Git object alternates, replace refs, SSH or Git template hooks.
func hydrationGit(ctx context.Context, log *slog.Logger, cwd string, limit int, args ...string) ([]byte, error) {
	return runHydrationGit(ctx, log, cwd, nil, limit, args...)
}

func runHydrationGit(ctx context.Context, log *slog.Logger, cwd string, input io.Reader, limit int, args ...string) ([]byte, error) {
	return runBoundedGit(ctx, log, cwd, input, nil, limit, "http", "", args...)
}

// RunLocalGit runs trusted local plumbing without network transports. If dst
// is set, the caller owns response deadlines and the byte stream is not captured.
func RunLocalGit(ctx context.Context, log *slog.Logger, cwd string, input io.Reader, dst io.Writer, limit int, args ...string) ([]byte, error) {
	return runBoundedGit(ctx, log, cwd, input, dst, limit, "file", "", args...)
}

func runBoundedGit(ctx context.Context, log *slog.Logger, cwd string, input io.Reader, dst io.Writer, limit int, transports, protocol string, args ...string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	cmd := exec.Command("git", append([]string{"-c", "http.followRedirects=false", "-c", "http.proxy=", "-c", "credential.helper=", "-c", "gc.auto=0", "-c", "maintenance.auto=false", "-c", "fetch.unpackLimit=1", "-c", "fetch.fsckObjects=true"}, args...)...)
	cmd.Dir = cwd
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_TERMINAL_PROMPT=0", "GIT_ALLOW_PROTOCOL=" + transports, "GIT_NO_REPLACE_OBJECTS=1"}
	if protocol == "version=2" {
		cmd.Env = append(cmd.Env, "GIT_PROTOCOL=version=2")
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	activity := make(chan struct{}, 1)
	var size atomic.Int64
	output := gitCapture{cap: limit, activity: activity, size: &size}
	failure := gitCapture{cap: gitErrorLimit, activity: activity, size: &size}
	cmd.Stdin = input
	cmd.Stdout = &output
	if dst != nil {
		cmd.Stdout = io.MultiWriter(dst, &gitCapture{activity: activity, size: &size})
	}
	cmd.Stderr = &failure
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	idle := time.NewTimer(5 * time.Minute)
	defer idle.Stop()
	warn := time.NewTimer(time.Minute)
	defer warn.Stop()
	terminate := func(reason error) ([]byte, error) {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
		grace := time.NewTimer(10 * time.Second)
		defer grace.Stop()
		select {
		case <-done:
			// The parent may exit before all descendants close their resources.
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		case <-grace.C:
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			<-done
		}
		return nil, reason
	}
	var lastSize int64
	for {
		select {
		case err := <-done:
			if ctx.Err() != nil {
				_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
				return nil, ctx.Err()
			}
			if output.truncated || failure.truncated {
				return nil, errGitOutputLimit
			}
			if err != nil && (strings.Contains(failure.String(), "returned error: 429") || strings.Contains(failure.String(), "rate limit exceeded")) {
				return nil, errGitRateLimit
			}
			if err != nil && (strings.Contains(failure.String(), "not our ref") || strings.Contains(failure.String(), "couldn't find remote ref") || strings.Contains(failure.String(), "unadvertised object")) {
				return nil, errGitMissing
			}
			return output.Bytes(), err
		case <-activity:
			lastSize = size.Load()
			idle.Reset(5 * time.Minute)
		case <-ctx.Done():
			return terminate(ctx.Err())
		case <-idle.C:
			if current := size.Load(); current != lastSize {
				lastSize = current
				idle.Reset(5 * time.Minute)
				continue
			}
			return terminate(errGitIdle)
		case <-warn.C:
			log.Warn("hydration git process still running")
			warn.Reset(5 * time.Minute)
		}
	}
}
