package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip34"
	"github.com/sharegap/grasp-gitea/internal/nostrstate"
	"github.com/sharegap/grasp-gitea/internal/nostrverify"
)

func fetchPrivateHookEvent(ctx context.Context, origin, route string, query url.Values) (*nostr.Event, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "http" || !net.ParseIP(u.Hostname()).IsLoopback() || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" {
		return nil, errors.New("invalid private hook origin")
	}
	token, err := os.ReadFile(envOrDefault("GRASP_HOOK_ADMIN_TOKEN_FILE", "/run/secrets/grasp-admin-api-token"))
	if err != nil {
		return nil, errors.New("cannot read private hook credential")
	}
	u.Path, u.RawQuery = route, query.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New("private hook verification unavailable")
	}
	var value struct {
		Event nostr.Event `json:"event"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&value); err != nil {
		return nil, err
	}
	if err := nostrverify.ValidateEventIDAndSignature(&value.Event); err != nil {
		return nil, err
	}
	return &value.Event, nil
}

func privateHookState(ctx context.Context, origin, route, owner, repo string) (*nip34.RepositoryState, error) {
	ev, err := fetchPrivateHookEvent(ctx, origin, route, url.Values{"pubkey": {owner}, "repo_id": {repo}})
	if err != nil {
		return nil, err
	}
	if ev == nil || ev.Kind != nostr.KindRepositoryState || ev.Tags.GetD() != repo || (route == "/repository-state/proposed" && ev.PubKey.Hex() != owner) {
		return nil, errors.New("private hook state not available")
	}
	if _, _, err := nostrstate.ParseParitySignedRefs(*ev); err != nil {
		return nil, errors.New("private hook state does not name usable full object IDs")
	}
	state := nip34.ParseRepositoryState(*ev)
	return &state, nil
}

type privateRefFetcher string

func (f privateRefFetcher) FetchEvent(ctx context.Context, id string) (*nostr.Event, error) {
	ev, err := fetchPrivateHookEvent(ctx, string(f), "/repository-state/accepted", url.Values{"id": {id}})
	if err == nil && ev != nil && ev.ID.Hex() != id {
		return nil, errors.New("private hook received wrong event")
	}
	return ev, err
}
