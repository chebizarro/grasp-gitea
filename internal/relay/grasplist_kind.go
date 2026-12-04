package relay

import "fiatjaf.com/nostr"

const (
	// KindUserGraspList is the NIP-34 replaceable event listing a user's
	// preferred GRASP service websocket URLs. It is user-owned content and
	// must not be minted with the bridge signing key for repository owners.
	KindUserGraspList = nostr.KindUserGraspList
)
