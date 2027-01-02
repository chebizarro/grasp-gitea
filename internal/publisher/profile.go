package publisher

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"fiatjaf.com/nostr"
)

// BridgeProfile is what the bridge says about itself in its own kind 0, so
// that clients showing the events it signs (merge statuses, repository
// state) can show who signed them. Empty fields are left out.
type BridgeProfile struct {
	Name    string
	About   string
	Picture string
	Banner  string
}

// IsEmpty reports whether there is nothing to publish.
func (p BridgeProfile) IsEmpty() bool { return p == BridgeProfile{} }

func (p BridgeProfile) content() (string, error) {
	fields := map[string]string{}
	for key, value := range map[string]string{"name": p.Name, "about": p.About, "picture": p.Picture, "banner": p.Banner} {
		if value != "" {
			fields[key] = value
		}
	}
	raw, err := json.Marshal(fields)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

// PublishBridgeProfile signs the bridge's kind 0 with the server signer and
// publishes it to the configured relays. The key stays with the signer; the
// bridge is the only process that can ask for this signature.
func (s *Service) PublishBridgeProfile(ctx context.Context, profile BridgeProfile) (*nostr.Event, error) {
	if profile.IsEmpty() {
		return nil, fmt.Errorf("bridge profile is empty")
	}
	content, err := profile.content()
	if err != nil {
		return nil, fmt.Errorf("encode bridge profile: %w", err)
	}
	ev := &nostr.Event{
		Kind:      nostr.KindProfileMetadata,
		CreatedAt: nostr.Timestamp(time.Now().Unix()),
		Content:   content,
		Tags:      nostr.Tags{},
	}
	if err := s.PublishEvent(ctx, ev); err != nil {
		return nil, err
	}
	return ev, nil
}
