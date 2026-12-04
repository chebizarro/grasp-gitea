package relay

import (
	"fiatjaf.com/nostr"
	cascadia "git.sharegap.net/cascadia/cascadia-nips/generated/go"
)

const (
	KindRepositoryAnnouncement = nostr.KindRepositoryAnnouncement
	KindRepositoryState        = nostr.KindRepositoryState
	KindPatch                  = nostr.KindPatch
	KindPROpen                 = nostr.KindGitPullRequest
	KindPRUpdate               = nostr.KindGitPullRequestUpdate
	KindIssue                  = nostr.KindIssue
	KindStatusOpen             = nostr.KindStatusOpen
	KindStatusApplied          = nostr.KindStatusApplied
	KindStatusClosed           = nostr.KindStatusClosed
	KindStatusDraft            = nostr.KindStatusDraft
	KindNIP22Comment           = nostr.KindComment
	KindNIP32Label             = nostr.KindLabel
	KindLoomWorkerAd           = cascadia.CAS_WORKER_AD
	// These legacy Loom/Hive wire values have no equivalent named upstream
	// constant. Their registry migration targets are not wire aliases.
	KindLoomJobRequest     = 5100
	KindLoomJobResult      = 5101
	KindLoomJobCancel      = 5102
	KindLoomJobStatus      = 30100
	KindHiveWorkflowRun    = 5401
	KindHiveWorkflowResult = 5402
)
