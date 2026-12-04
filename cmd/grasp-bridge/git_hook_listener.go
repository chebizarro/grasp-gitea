package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

func listenGitHooks(socket, addr string) (net.Listener, error) {
	if socket == "" {
		addr = strings.TrimSpace(addr)
		if addr == "" {
			addr = "127.0.0.1:8091"
		}
		host, _, err := net.SplitHostPort(addr)
		if err != nil || !net.ParseIP(host).IsLoopback() {
			return nil, errors.New("GRASP_GIT_HOOK_LISTEN must use a loopback IP and port")
		}
		return net.Listen("tcp", addr)
	}
	if !filepath.IsAbs(socket) {
		return nil, errors.New("GRASP_GIT_HOOK_SOCKET must use an absolute path in a private directory")
	}
	if info, err := os.Lstat(socket); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return nil, errors.New("Git hook socket path contains a non-socket file")
		}
		conn, err := net.DialTimeout("unix", socket, time.Second)
		if err == nil {
			conn.Close()
			return nil, errors.New("a Git hook listener is already running")
		}
		if !errors.Is(err, syscall.ECONNREFUSED) {
			return nil, fmt.Errorf("check previous Git hook socket: %w", err)
		}
		if err := os.Remove(socket); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	listener, err := net.Listen("unix", socket)
	if err != nil {
		return nil, err
	}
	// Only the bridge and forge mount the private directory; the socket
	// accepts connections across their UIDs and still requires hook credentials.
	if err := os.Chmod(socket, 0666); err != nil {
		listener.Close()
		return nil, err
	}
	return listener, nil
}
