package main

import (
	"net"
	"os"
	"testing"
	"time"
)

func TestGitHookListenerRejectsPublicBindAndReopensStaleSocket(t *testing.T) {
	if listener, err := listenGitHooks("", "0.0.0.0:0"); err == nil {
		listener.Close()
		t.Fatal("hook listener allowed a public bind")
	}
	dir, err := os.MkdirTemp("", "g-hl-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := dir + "/s"
	stale, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	stale.SetUnlinkOnClose(false)
	if err := stale.Close(); err != nil {
		t.Fatal(err)
	}
	listener, err := listenGitHooks(socket, "")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if duplicate, err := listenGitHooks(socket, ""); err == nil {
		duplicate.Close()
		t.Fatal("replaced a live hook listener")
	}
	conn, err := net.DialTimeout("unix", socket, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
}
