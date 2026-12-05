package graspci

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip44"
	"github.com/sharegap/grasp-gitea/internal/graspci/wire"
)

type bunkerWireValue struct {
	Ephemeral  string `json:"ephemeral"`
	Ciphertext string `json:"ciphertext"`
}
type bunkerWireVector struct {
	Credential string            `json:"nbunksec"`
	Scope      scopeSeal         `json:"scope"`
	Values     []bunkerWireValue `json:"values"`
}

func distinctBunkerEphemerals(vector bunkerWireVector) bool {
	seen := map[string]bool{vector.Scope.Ephemeral: true}
	for _, v := range vector.Values {
		if v.Ephemeral == "" || seen[v.Ephemeral] {
			return false
		}
		seen[v.Ephemeral] = true
	}
	return len(vector.Values) > 1
}

func TestCIBunkerPinnedRustWire(t *testing.T) {
	checker := os.Getenv("GRASP_BUNKER_WIRE_CHECKER")
	if checker == "" {
		t.Skip("run check-bunker-rust-wire.sh with the pinned reference")
	}
	user := nostr.SecretKey{31: 1}
	issuer := bunkerConnection{remote: nostr.Generate().Public(), client: nostr.Generate(), relays: []string{"wss://relay.example/"}}
	credential, err := issuer.credential()
	clear(issuer.client[:])
	if err != nil {
		t.Fatal(err)
	}
	scope, err := newScopeSeal(user.Public())
	if err != nil {
		t.Fatal(err)
	}
	pub, err := bunkerPubkey(scope.Public)
	if err != nil {
		t.Fatal(err)
	}
	goVector := bunkerWireVector{Credential: credential, Scope: scope}
	for _, value := range []string{"Go sealed one", "Go sealed two"} {
		from, ct, err := sealNIP44(pub, []byte(value))
		if err != nil {
			t.Fatal(err)
		}
		goVector.Values = append(goVector.Values, bunkerWireValue{from, ct})
	}
	if !distinctBunkerEphemerals(goVector) {
		t.Fatal("Go wire vector reused an ephemeral key")
	}
	raw, err := json.Marshal(goVector)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(raw)
	run := func(input []byte) ([]byte, error) {
		cmd := exec.CommandContext(t.Context(), checker)
		cmd.Stdin = bytes.NewReader(input)
		return cmd.Output()
	}
	bad := goVector
	bad.Values = append([]bunkerWireValue(nil), bad.Values...)
	bad.Values[1].Ephemeral = bad.Values[0].Ephemeral
	wrong, err := json.Marshal(bad)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(wrong)
	if _, err := run(wrong); err == nil {
		t.Fatal("Rust checker accepted a reused ephemeral key")
	}
	out, err := run(raw)
	if err != nil {
		t.Fatalf("pinned Rust rejected the Go vector: %v", err)
	}
	defer clear(out)
	var rust bunkerWireVector
	if err = json.Unmarshal(out, &rust); err != nil {
		t.Fatal(err)
	}
	if !distinctBunkerEphemerals(rust) {
		t.Fatal("Rust vector reused an ephemeral key")
	}
	parsed, err := parseBunkerConnection(rust.Credential)
	if err != nil || parsed.pairing {
		t.Fatal("Go rejected Rust's sanitized credential")
	}
	clear(parsed.client[:])
	from, err := bunkerPubkey(rust.Scope.Ephemeral)
	if err != nil {
		t.Fatal(err)
	}
	shared, err := nip44.GenerateConversationKey(from, user)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(shared[:])
	secret, err := nip44.Decrypt(rust.Scope.Ciphertext, shared)
	if err != nil {
		t.Fatal(err)
	}
	sk, err := nostr.SecretKeyFromHex(secret)
	if err != nil || sk.Public().Hex() != rust.Scope.Public || user.Public().Hex() != rust.Scope.User {
		t.Fatal("Rust scope wrap did not open to its advertised key")
	}
	defer clear(sk[:])
	for i, want := range []string{"Rust sealed one", "Rust sealed two"} {
		value, err := (sealedValue{Ephemeral: rust.Values[i].Ephemeral, Ciphertext: rust.Values[i].Ciphertext}).open(sk)
		if err != nil || string(value) != want {
			t.Fatal("Rust sealed value did not open in Go")
		}
		clear(value)
	}
}

func TestCISecretPlaintextRejectsExtraField(t *testing.T) {
	author := nostr.SecretKey{31: 1}.Public()
	valid := `{"author":"` + author.Hex() + `","created_at":1,"set":{"TOKEN":"value"},"remove":[]}`
	if _, err := wire.ParseSecretPlaintext([]byte(valid), author, 1, nil); err != nil {
		t.Fatalf("valid control rejected: %v", err)
	}
	bad := strings.TrimSuffix(valid, "}") + `,"plaintext":"unexpected"}`
	if _, err := wire.ParseSecretPlaintext([]byte(bad), author, 1, nil); err == nil {
		t.Fatal("extra plaintext field accepted")
	}
}
