// Copyright 2026 Sharegap contributors. All rights reserved.
// Use of this source code is governed by a BSD-style license.

package relay

import (
	"context"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/khatru"
)

// closedReasons is a log handler that hands over the reason attribute of each
// "relay event stream closed" record.
type closedReasons struct {
	slog.Handler
	reasons chan string
}

func (closedReasons) Enabled(context.Context, slog.Level) bool { return true }

func (h closedReasons) Handle(_ context.Context, record slog.Record) error {
	if record.Message != "relay event stream closed" {
		return nil
	}
	reason := ""
	record.Attrs(func(attr slog.Attr) bool {
		if attr.Key == "reason" {
			reason = attr.Value.String()
		}
		return true
	})
	select {
	case h.reasons <- reason:
	default:
	}
	return nil
}

func TestSubscriberLogsWhyARelayClosedTheSubscription(t *testing.T) {
	refusing := khatru.NewRelay()
	refusing.OnRequest = func(context.Context, nostr.Filter) (bool, string) {
		return true, "restricted: this relay does not serve that filter"
	}
	srv := httptest.NewServer(refusing)
	t.Cleanup(srv.Close)

	reasons := make(chan string, 1)
	logger := slog.New(closedReasons{Handler: slog.DiscardHandler, reasons: reasons})
	handler := func(context.Context, *nostr.Event, string) error { return nil }
	subscriber := New([]string{"ws" + strings.TrimPrefix(srv.URL, "http")}, handler, logger)

	ctx, cancel := context.WithCancel(t.Context())
	subscriber.Run(ctx)
	t.Cleanup(subscriber.Wait)
	t.Cleanup(cancel)

	select {
	case reason := <-reasons:
		if !strings.Contains(reason, "restricted: this relay does not serve that filter") {
			t.Fatalf("the warning does not carry the relay's reason: %q", reason)
		}
	case <-ctx.Done():
		t.Fatal("the subscriber stopped before it logged a closed stream")
	}
}
