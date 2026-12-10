package relay

import cascadia "git.sharegap.net/cascadia/cascadia-nips/generated/go"

const (
	KindLoomWorkerAd = cascadia.CAS_WORKER_AD
	// These legacy Loom/Hive wire values have no equivalent named upstream
	// constant. Their registry migration targets are not wire aliases.
	KindLoomJobRequest     = 5100
	KindLoomJobResult      = 5101
	KindLoomJobCancel      = 5102
	KindLoomJobStatus      = 30100
	KindHiveWorkflowRun    = 5401
	KindHiveWorkflowResult = 5402
)
