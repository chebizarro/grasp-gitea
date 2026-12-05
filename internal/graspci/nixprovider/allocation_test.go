package nixprovider

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestGrantSecretSerializationPreservesUTF8AndControls(t *testing.T) {
	const sample = "quotes \" and \\ with NUL \x00, ESC \x1b and 雪"
	value := []byte(sample)
	raw, err := encodeGrantSecrets([]byte(`{"coordinator":"test"}`), map[string][]byte{"TOKEN": value})
	if err != nil {
		t.Fatal(err)
	}
	defer clear(raw)
	var decoded struct {
		Secrets map[string]string `json:"secrets"`
	}
	if err = json.Unmarshal(raw, &decoded); err != nil || decoded.Secrets["TOKEN"] != sample {
		t.Fatalf("invalid grant JSON: %v", err)
	}
	nearLimit := bytes.Repeat([]byte{'\n'}, 16<<10)
	if raw, err := encodeGrantSecrets([]byte("{}"), map[string][]byte{"NEWLINES": nearLimit}); err != nil {
		t.Fatalf("previously valid newline-heavy grant became too large: %v", err)
	} else {
		clear(raw)
	}
	if raw, err := encodeGrantSecrets([]byte("{}"), map[string][]byte{"BIG": make([]byte, 16<<10)}); raw != nil || err == nil {
		t.Fatal("escaped mutable grant exceeded the wire plaintext cap")
	}
}
