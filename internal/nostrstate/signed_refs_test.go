package nostrstate

import (
	"strings"
	"testing"

	"fiatjaf.com/nostr"
)

func TestParseSignedRefsRejectsDirectoryFileConflict(t *testing.T) {
	oid := strings.Repeat("a", 40)
	ev := nostr.Event{Kind: nostr.KindRepositoryState, Tags: nostr.Tags{
		{"refs/heads/topic", oid}, {"refs/heads/topic/child", oid},
	}}
	if _, _, err := ParseSignedRefs(ev); err == nil || !strings.Contains(err.Error(), "conflicting signed refs") {
		t.Fatalf("want ref conflict rejection, got %v", err)
	}
}
