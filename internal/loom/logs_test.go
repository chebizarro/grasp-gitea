package loom

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"strings"
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestBlossomFetcherVerifiesDigestCapAndTail(t *testing.T) {
	body := append([]byte("first line\nlast log line"), 0)
	sum := sha256.Sum256(body)
	rawURL := "https://blossom.example/" + hex.EncodeToString(sum[:])
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(string(body))),
			ContentLength: int64(len(body)), Header: make(http.Header), Request: req}, nil
	})}
	fetcher := newBlossomFetcher(client, int64(len(body)))
	artifact, err := fetcher.Fetch(context.Background(), rawURL)
	if err != nil {
		t.Fatal(err)
	}
	if artifact.Digest != hex.EncodeToString(sum[:]) || artifact.Size != int64(len(body)) ||
		artifact.Tail != "first line last log line" {
		t.Fatalf("artifact = %#v", artifact)
	}
	// Workers publish logs as <sha256>.txt; the extension is part of the URL only.
	withExt, err := fetcher.Fetch(context.Background(), rawURL+".txt")
	if err != nil || withExt.Digest != artifact.Digest || withExt.Tail != artifact.Tail {
		t.Fatalf("digest URL with extension: %#v, %v", withExt, err)
	}

	if _, err := newBlossomFetcher(client, int64(len(body)-1)).Fetch(context.Background(), rawURL); err == nil {
		t.Fatal("oversized Blossom body accepted")
	}
	badURL := "https://blossom.example/" + strings.Repeat("0", 64)
	if _, err := fetcher.Fetch(context.Background(), badURL); err == nil {
		t.Fatal("digest mismatch accepted")
	}
}

func TestBlossomFetcherUsesSSRFEgressGuard(t *testing.T) {
	sum := sha256.Sum256([]byte("log"))
	rawURL := "https://127.0.0.1/" + hex.EncodeToString(sum[:])
	for _, origins := range [][]string{nil, {"https://blossom.example"}} {
		fetcher, err := NewBlossomFetcher(1024, origins...)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fetcher.Fetch(context.Background(), rawURL); err == nil || !strings.Contains(err.Error(), "unsafe") {
			t.Fatalf("private Blossom target was not rejected by safefetch: %v", err)
		}
	}
	if _, err := NewBlossomFetcher(1024, "https://10.0.0.5"); err == nil || !strings.Contains(err.Error(), "LOOM_LOG_INTERNAL_ORIGINS") {
		t.Fatalf("an address was accepted as an internal origin: %v", err)
	}
}

func TestBlossomDigestRequiresCanonicalReference(t *testing.T) {
	for _, raw := range []string{
		"http://blossom.example/" + strings.Repeat("0", 64),
		"https://blossom.example/not-a-digest",
		"https://user@blossom.example/" + strings.Repeat("0", 64),
		"https://blossom.example/" + strings.Repeat("0", 64) + ".",
		"https://blossom.example/" + strings.Repeat("0", 64) + ".tar.gz",
		"https://blossom.example/" + strings.Repeat("0", 64) + ".t%2Fx",
		"https://blossom.example/" + strings.Repeat("0", 63) + ".txt",
		"https://blossom.example/" + strings.Repeat("0", 64) + "/log.txt",
	} {
		if _, err := blossomDigest(raw); err == nil {
			t.Fatalf("unsafe/noncanonical URL accepted: %s", raw)
		}
	}
	want := strings.Repeat("a", 64)
	for _, raw := range []string{
		"https://blossom.example/" + want,
		"https://blossom.example/" + strings.ToUpper(want) + ".txt",
		"https://blossom.example/" + want + ".log",
	} {
		if got, err := blossomDigest(raw); err != nil || got != want {
			t.Fatalf("canonical URL %s: %q, %v", raw, got, err)
		}
	}
}
