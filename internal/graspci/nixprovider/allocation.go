package nixprovider

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip44"
	"github.com/sharegap/grasp-gitea/internal/graspci/wire"
	"github.com/sharegap/grasp-gitea/internal/graspci/workflow"
	"github.com/sharegap/grasp-gitea/internal/relay"
)

// AllocationRequest is constructed after current authority and input evidence
// have been checked. Clone URLs come only from the admitted announcement set.
type AllocationRequest struct {
	Coordinator          nostr.PubKey
	Run, JobID           string
	Job                  *workflow.Job
	Common               nostr.Tags
	Inputs               nostr.Tags
	Clones, ResultRelays []string
	LatestStart          nostr.Timestamp
	Timeout              uint64
	PRBound              bool
	// AllowSharedCache is decided at handoff by current confirmed maintainership.
	AllowSharedCache bool
	Secrets          map[string][]byte
}

type SignedAllocation struct {
	ID                        nostr.ID
	Raw, Advertisement        []byte
	InboxRelays, ResultRelays []string
	LatestStart               nostr.Timestamp
}

func BuildAllocation(now nostr.Timestamp, selected Candidate, r AllocationRequest, sign func(*nostr.Event) error) (SignedAllocation, error) {
	var result SignedAllocation
	if sign == nil || r.Job == nil || r.JobID == "" || r.Timeout == 0 || r.Coordinator == (nostr.PubKey{}) || len(r.Clones) == 0 {
		return result, fmt.Errorf("incomplete allocation request")
	}
	var adEvent nostr.Event
	if err := json.Unmarshal(selected.raw, &adEvent); err != nil || adEvent.ID != selected.ID || adEvent.PubKey != selected.Provider || adEvent.CreatedAt > now {
		return result, fmt.Errorf("invalid selected advertisement")
	}
	ad, err := wire.ParseAdvertisement(&adEvent, now)
	if err != nil || ad.Isolation != "hardware-vm" || ad.Available == 0 || ad.Offering != selected.Offering || !slices.Contains(ad.Selectors, "nix:"+r.Job.System) || r.Job.Environment != "" && r.Job.Environment != ad.EnvironmentDigest {
		return result, fmt.Errorf("selected advertisement is not eligible")
	}
	resultRelays, err := normalizedRelays(r.ResultRelays)
	if err != nil || len(resultRelays) == 0 {
		return result, fmt.Errorf("allocation requires normalized result relays")
	}
	if len(r.Inputs) > 256 || len(r.Common) > 128 {
		return result, fmt.Errorf("allocation exceeds binding limits")
	}
	var tags nostr.Tags
	var repo, commit, trigger string
	prBound := r.PRBound
	for _, t := range r.Common {
		if len(t) < 2 {
			return result, fmt.Errorf("invalid allocation common tag")
		}
		switch t[0] {
		case "a":
			if repo == "" {
				repo = t[1]
			}
		case "c":
			if commit == "" {
				commit = t[1]
			}
		case "o":
			trigger = t[1]
		case "E":
			prBound = true
		case "w", "r", "K", "P", "e", "k", "p", "issue", "release", "release-asset":
		default:
			return result, fmt.Errorf("unexpected allocation common tag %q", t[0])
		}
		tags = append(tags, slices.Clone(t))
	}
	prBound = prBound || trigger == workflow.PullRequest
	j := r.Job
	if err := workflow.ValidateSecretNames(j.Secrets); err != nil {
		return result, err
	}
	if len(j.Secrets) != len(r.Secrets) || len(j.Secrets) > 0 && (!selected.secretApproved || prBound) {
		return result, fmt.Errorf("allocation secret authorization failed")
	}
	expiry := min(now+1800, ad.Expires)
	if r.LatestStart != 0 {
		expiry = min(expiry, r.LatestStart)
	}
	if expiry <= now {
		return result, fmt.Errorf("allocation start deadline elapsed")
	}
	tags = append(tags, nostr.Tag{"p", adEvent.PubKey.Hex(), "", "job-provider"}, nostr.Tag{"q", strconv.Itoa(int(wire.ProviderOffering)) + ":" + adEvent.PubKey.Hex() + ":" + ad.Offering, selected.Relay, "", "allocation-key", adEvent.ID.Hex()}, nostr.Tag{"q", strconv.Itoa(int(wire.WorkflowProgress)) + ":" + r.Coordinator.Hex() + ":" + r.Run, resultRelays[0]}, nostr.Tag{"job", r.JobID})
	hasBuild := j.Build != "" || len(j.Steps) > 0 && j.Steps[0].Build != ""
	switch {
	case j.Build != "":
		tags = append(tags, nostr.Tag{"nix", "build", j.Build})
	case len(j.Steps) > 0:
		tags = append(tags, nostr.Tag{"nix", "steps", j.System})
		for _, s := range j.Steps {
			if s.Build != "" {
				t := nostr.Tag{"build-step", s.ID, s.Build}
				if s.Cache != "" || len(s.Secrets) > 0 {
					policy := "private"
					if s.Cache == "shared" {
						policy = "cache"
					}
					t = append(t, policy)
					t = append(t, s.Secrets...)
				}
				tags = append(tags, t)
			} else {
				cleanup := ""
				if s.Cleanup != "" {
					cleanup = workflow.CommandAttribute(j.System, s.Cleanup)
				}
				tags = append(tags, nostr.Tag{"run-step", s.ID, workflow.CommandAttribute(j.System, s.Run), cleanup})
			}
		}
	case j.Run != "":
		tags = append(tags, nostr.Tag{"nix", "run", workflow.CommandAttribute(j.System, j.Run)})
	default:
		return result, fmt.Errorf("missing job action")
	}
	tags = append(tags, nostr.Tag{"S", "nix:" + j.System})
	if ad.EnvironmentDigest != "" {
		tags = append(tags, nostr.Tag{"x", ad.EnvironmentDigest, ad.EnvironmentURL})
	}
	requirements, err := requirementTags(j.Requirements)
	if err != nil {
		return result, err
	}
	tags = append(tags, requirements...)
	cache := "none"
	if hasBuild && r.AllowSharedCache && !prBound {
		cache = "shared"
	}
	tags = append(tags, nostr.Tag{"cache-write", cache})
	for _, clone := range r.Clones {
		tags = append(tags, nostr.Tag{"clone", clone})
	}
	for _, input := range r.Inputs {
		if len(input) < 5 || input[0] != "input" {
			return result, fmt.Errorf("invalid allocation input tag")
		}
		tags = append(tags, slices.Clone(input))
	}
	tags = appendArtifactPaths(tags, j.Artifacts, "")
	for _, step := range j.Steps {
		tags = appendArtifactPaths(tags, step.Artifacts, step.ID)
	}
	for _, name := range slices.Sorted(maps.Keys(j.PublicOutputs)) {
		tags = append(tags, nostr.Tag{"output-path", name, j.PublicOutputs[name]})
	}
	for _, endpoint := range resultRelays {
		tags = append(tags, nostr.Tag{"result-relay", endpoint})
	}
	timeout := r.Timeout
	if j.Timeout != 0 {
		timeout = min(timeout, uint64(j.Timeout))
	}
	tags = append(tags, nostr.Tag{"timeout", strconv.FormatUint(timeout, 10)})
	if j.Cancellation.Grace != 0 {
		tags = append(tags, nostr.Tag{"grace", strconv.FormatUint(min(timeout, uint64(j.Cancellation.Grace)), 10)})
	}
	tags = append(tags, nostr.Tag{"expiration", strconv.FormatInt(int64(expiry), 10)})
	ev := nostr.Event{Kind: wire.Allocation, CreatedAt: now, Tags: tags}
	if len(j.Secrets) > 0 {
		values := make(map[string][]byte, len(j.Secrets))
		for _, name := range j.Secrets {
			value, ok := r.Secrets[name]
			if !ok || len(value) == 0 || len(value) > 16<<10 {
				return result, fmt.Errorf("required allocation secret missing or oversized")
			}
			values[name] = value
		}
		for _, name := range slices.Sorted(maps.Keys(values)) {
			ev.Tags = append(ev.Tags, nostr.Tag{"secret", name})
		}
		if err := encryptSecrets(&ev, ad.Recipient, r.Coordinator.Hex(), repo, commit, r.Run, r.JobID, values); err != nil {
			return result, fmt.Errorf("allocation secret encryption failed")
		}
	}
	if err := sign(&ev); err != nil {
		return result, err
	}
	if ev.PubKey != r.Coordinator {
		return result, fmt.Errorf("wrong allocation signer")
	}
	b, err := wire.ParseAllocationBinding(&ev, &adEvent, now)
	if err != nil {
		return result, err
	}
	inboxes, err := normalizedRelays(b.InboxRelays)
	if err != nil || len(inboxes) == 0 {
		return result, fmt.Errorf("invalid allocation inboxes")
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		return result, err
	}
	return SignedAllocation{ev.ID, raw, selected.SignedJSON(), inboxes, resultRelays, expiry}, nil
}

func normalizedRelays(endpoints []string) ([]string, error) {
	if len(endpoints) > 16 {
		return nil, fmt.Errorf("too many relay endpoints")
	}
	var result []string
	for _, endpoint := range endpoints {
		n, err := relay.NormalizeEndpoint(endpoint)
		if err != nil {
			return nil, err
		}
		if !slices.Contains(result, n) {
			result = append(result, n)
		}
	}
	return result, nil
}

func appendArtifactPaths(tags nostr.Tags, paths map[string]workflow.Artifact, step string) nostr.Tags {
	for _, name := range slices.Sorted(maps.Keys(paths)) {
		a := paths[name]
		t := nostr.Tag{"artifact-path", name, a.Path, a.Storage, a.Package, step}
		for len(t) > 3 && t[len(t)-1] == "" {
			t = t[:len(t)-1]
		}
		tags = append(tags, t)
	}
	return tags
}

func encryptSecrets(ev *nostr.Event, recipient, coordinator, repository, commit, run, job string, values map[string][]byte) error {
	receiver, err := nostr.PubKeyFromHex(recipient)
	if err != nil {
		return err
	}
	key := nostr.Generate()
	defer clear(key[:])
	sender := nostr.GetPublicKey(key)
	if sender == receiver || sender.Hex() == coordinator {
		return fmt.Errorf("allocation sender key reused")
	}
	conv, err := nip44.GenerateConversationKey(receiver, key)
	if err != nil {
		return err
	}
	defer clear(conv[:])
	header, err := json.Marshal(struct {
		Coordinator string          `json:"coordinator"`
		CreatedAt   nostr.Timestamp `json:"created_at"`
		Repository  string          `json:"repository"`
		Commit      string          `json:"commit"`
		WorkflowRun string          `json:"workflow_run"`
		Job         string          `json:"job"`
	}{coordinator, ev.CreatedAt, repository, commit, run, job})
	if err != nil {
		return err
	}
	data, err := encodeGrantSecrets(header, values)
	if err != nil {
		return err
	}
	defer clear(data)
	// The pinned NIP-44 API takes a string; its internal copy cannot be
	// wiped here. Keep our values and serialization buffer mutable.
	ciphertext, err := nip44.Encrypt(string(data), conv)
	if err != nil {
		return err
	}
	if len(ciphertext) > 100<<10 {
		return fmt.Errorf("allocation ciphertext exceeds protocol limit")
	}
	ev.Content = ciphertext
	ev.Tags = append(ev.Tags, nostr.Tag{"sender", sender.Hex()}, nostr.Tag{"recipient", recipient}, nostr.Tag{"encryption", "nip44-v2"})
	return nil
}

// encodeGrantSecrets appends the secret object into one bounded buffer,
// so a grow operation never leaves a superseded plaintext copy behind.
func encodeGrantSecrets(header []byte, values map[string][]byte) (result []byte, err error) {
	const field = `,"secrets":{`
	const hex = "0123456789abcdef"
	data := make([]byte, 0, 65535)
	defer func() {
		if err != nil {
			clear(data)
		}
	}()
	tooLarge := fmt.Errorf("allocation plaintext exceeds protocol limit")
	if len(header)+len(field)+2 > cap(data) {
		return nil, tooLarge
	}
	data = append(data, header[:len(header)-1]...)
	data = append(data, field...)
	for i, name := range slices.Sorted(maps.Keys(values)) {
		value := values[name]
		if !utf8.Valid(value) {
			return nil, fmt.Errorf("secret contains invalid UTF-8")
		}
		nameJSON, _ := json.Marshal(name)
		if len(data)+len(nameJSON)+4 > cap(data) {
			return nil, tooLarge
		}
		if i > 0 {
			data = append(data, ',')
		}
		data = append(data, nameJSON...)
		data = append(data, ':', '"')
		for _, b := range value {
			n := 1
			var short byte
			switch b {
			case '\b':
				short = 'b'
			case '\f':
				short = 'f'
			case '\n':
				short = 'n'
			case '\r':
				short = 'r'
			case '\t':
				short = 't'
			case '"', '\\':
				short = b
			}
			if short != 0 {
				n = 2
			} else if b < 32 {
				n = 6
			}
			if len(data)+n+3 > cap(data) {
				return nil, tooLarge
			}
			switch n {
			case 6:
				data = append(data, '\\', 'u', '0', '0', hex[b>>4], hex[b&15])
			case 2:
				data = append(data, '\\', short)
			default:
				data = append(data, b)
			}
		}
		if len(data)+3 > cap(data) {
			return nil, tooLarge
		}
		data = append(data, '"')
	}
	return append(data, '}', '}'), nil
}

// BuildCancellation retains the original signed body. The outer cancellation
// has e and p; the repository binding is in its embedded allocation proof.
func BuildCancellation(a SignedAllocation, now nostr.Timestamp, force bool, sign func(*nostr.Event) error) (nostr.Event, error) {
	var allocation, ad nostr.Event
	if sign == nil || json.Unmarshal(a.Raw, &allocation) != nil || json.Unmarshal(a.Advertisement, &ad) != nil || allocation.ID != a.ID || now < allocation.CreatedAt {
		return nostr.Event{}, fmt.Errorf("invalid cancellation source")
	}
	kind := wire.AllocationCancel
	if force {
		kind = wire.AllocationForce
	}
	ev := nostr.Event{Kind: kind, CreatedAt: now, Content: string(a.Raw), Tags: nostr.Tags{{"e", allocation.ID.Hex()}, {"p", ad.PubKey.Hex()}}}
	if err := sign(&ev); err != nil {
		return nostr.Event{}, err
	}
	if _, proof, err := wire.ParseAllocationCancellation(&ev, &ad); err != nil || !strings.EqualFold(ev.PubKey.Hex(), allocation.PubKey.Hex()) || string(proof) != string(a.Raw) {
		return nostr.Event{}, fmt.Errorf("invalid allocation cancellation proof")
	}
	return ev, nil
}
