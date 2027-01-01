package relaydial

import (
	"context"
	"errors"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"fiatjaf.com/nostr"
)

func TestPublicRelaysAreRecognised(t *testing.T) {
	for relayURL, want := range map[string]bool{
		"wss://nos.lol":            true,
		"wss://NOS.LOL/":           true,
		"wss://relay.damus.io":     true,
		"wss://relay.nostr.band/":  true,
		"wss://relay.sharegap.net": false,
		// Other public relays are used: repositories are published publicly.
		"wss://relay.primal.net":           false,
		"wss://purplepag.es":               false,
		"ws://192.168.40.104:3334/relay":   false,
		"wss://notdamus.io":                false,
		"wss://relay.damus.io.example.net": false,
	} {
		if got := Public(relayURL); got != want {
			t.Errorf("Public(%q) = %v, want %v", relayURL, got, want)
		}
	}
}

func TestAllowedKeepsOnlyTheFleetsRelaysInOrder(t *testing.T) {
	got := Allowed([]string{"wss://relay.sharegap.net", "wss://nos.lol", "wss://relay.damus.io", "wss://grasp.sharegap.net"})
	if want := []string{"wss://relay.sharegap.net", "wss://grasp.sharegap.net"}; !slices.Equal(got, want) {
		t.Fatalf("Allowed = %v, want %v", got, want)
	}
}

func TestConnectRefusesAPublicRelayWithoutDialing(t *testing.T) {
	// A cancelled context makes any dial fail with the context's error, so
	// ErrPublicRelay can only come from the refusal made before dialing.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, relayURL := range []string{"wss://nos.lol", "wss://relay.damus.io"} {
		relay, err := Connect(ctx, relayURL, nostr.RelayOptions{})
		if relay != nil || !errors.Is(err, ErrPublicRelay) {
			t.Fatalf("Connect(%q) = %v, %v; want ErrPublicRelay", relayURL, relay, err)
		}
	}
	if _, err := Connect(ctx, "ws://127.0.0.1:1", nostr.RelayOptions{}); err == nil || errors.Is(err, ErrPublicRelay) {
		t.Fatalf("a fleet relay was refused as public: %v", err)
	}
}

// Every relay connection the bridge opens goes through Connect, so the
// refusal cannot be walked around by a new call site.
func TestNothingElseOpensARelayConnection(t *testing.T) {
	root := filepath.Join("..", "..")
	var offenders []string
	for _, dir := range []string{"internal", "cmd"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") ||
				strings.Contains(path, filepath.Join("internal", "relaydial")) {
				return nil
			}
			file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
			if err != nil {
				return err
			}
			for _, imp := range file.Imports {
				if imp.Path.Value != `"fiatjaf.com/nostr"` {
					continue
				}
				name := "nostr"
				if imp.Name != nil {
					name = imp.Name.Name
				}
				source, err := os.ReadFile(path)
				if err != nil {
					return err
				}
				if strings.Contains(string(source), name+".RelayConnect(") {
					offenders = append(offenders, path)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(offenders) > 0 {
		t.Fatalf("relay connections opened outside relaydial.Connect: %v", offenders)
	}
}
