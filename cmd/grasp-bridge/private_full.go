//go:build full

package main

import (
	"context"
	"net/http"
	"slices"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/khatru"
	"github.com/sharegap/grasp-gitea/internal/config"
	"github.com/sharegap/grasp-gitea/internal/graspprivate"
)

func newPrivateRelayGate(ctx context.Context, cfg config.Config, r *khatru.Relay) (*graspprivate.Gate, error) {
	endpoint, err := privateRelayEndpoint(cfg)
	if err != nil {
		return nil, err
	}
	key, err := cfg.OpenServiceSigner()
	if err != nil {
		return nil, err
	}
	pk := key.Public()
	r.Info.PubKey = &pk
	// NIP-86 is not exposed through the private relay gateway.
	r.Info.SupportedNIPs = slices.DeleteFunc(r.Info.SupportedNIPs, func(n any) bool { return n == 86 })
	r.OnConnect = func(ctx context.Context) {
		ws := khatru.GetConnection(ctx)
		// The in-memory upgrade is the sole source of authenticated identity.
		// Set it before khatru processes frames, including its NIP-70 check.
		if pk := graspprivate.Identity(ws.Request); pk != (nostr.PubKey{}) {
			ws.AuthedPublicKeys = append(ws.AuthedPublicKeys, pk)
		}
	}
	return &graspprivate.Gate{Members: graspprivate.NewMembers(cfg.GRASPPrivateMembers), Endpoint: endpoint, Lifetime: ctx, Relay: http.HandlerFunc(r.HandleWebsocket)}, nil
}
