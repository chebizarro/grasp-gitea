package wire

import (
	"fmt"
	"strings"

	"fiatjaf.com/nostr"
)

func validateIssueRelease(f fields, reason string) error {
	var releaseAddress nostr.Tag
	for _, tag := range f["a"] {
		if !strings.HasPrefix(field(tag, 1), "30063:") {
			continue
		}
		if releaseAddress != nil || len(tag) < 4 || !lowerHex(tag[3], 32) || tag[2] != "" && !relayURL(tag[2]) {
			return fmt.Errorf("invalid release address binding")
		}
		releaseAddress = tag
	}
	release := reason == "release" || releaseAddress != nil || len(f["release"])+len(f["release-asset"]) != 0
	issue := reason == "issues" || len(f["issue"]) != 0
	if issue && release || (issue || release) && len(f["E"]) != 0 {
		return fmt.Errorf("ambiguous execution trigger context")
	}
	if release {
		if !enum(reason, "release", "manual") || len(f["r"]) != 0 || releaseAddress == nil {
			return fmt.Errorf("invalid release execution context")
		}
		tag, err := f.one("release", 4)
		if err != nil {
			return err
		}
		app, ok := strings.CutPrefix(tag[1], "32267:")
		owner, identifier, joined := strings.Cut(app, ":")
		if !ok || !joined || !pubkey(owner) || identifier == "" || tag[2] == "" || tag[3] == "" || releaseAddress[1] != "30063:"+app+"@"+tag[2] {
			return fmt.Errorf("release address differs from application and version")
		}
		seen := map[string]bool{}
		for _, asset := range f["release-asset"] {
			id := field(asset, 1)
			if !lowerHex(id, 32) || seen[id] {
				return fmt.Errorf("invalid or duplicate release asset")
			}
			seen[id] = true
		}
	}
	if issue {
		if !enum(reason, "issues", "manual") {
			return fmt.Errorf("invalid issue execution context")
		}
		tag, e1 := f.one("issue", 5)
		ref, e2 := f.one("r", 2)
		if e1 != nil || e2 != nil || !gitRef(field(ref, 1)) || !lowerHex(field(tag, 1), 32) || !lowerHex(field(tag, 2), 32) || !enum(field(tag, 3), "opened", "closed", "reopened") {
			return fmt.Errorf("invalid issue activity binding")
		}
	}
	return nil
}
