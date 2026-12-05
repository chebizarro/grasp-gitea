CREATE TABLE IF NOT EXISTS ci_ledger_identity (
    singleton INTEGER NOT NULL PRIMARY KEY CHECK (singleton = 1),
    coordinator_pubkey TEXT NOT NULL CHECK (length(coordinator_pubkey) = 64),
    act_publisher_pubkey TEXT NOT NULL CHECK (length(act_publisher_pubkey) IN (0,64)),
    service_pubkey TEXT NOT NULL CHECK (length(service_pubkey) IN (0,64))
);
CREATE TABLE IF NOT EXISTS ci_runs (
    run_id TEXT NOT NULL PRIMARY KEY,
    claim_key TEXT NOT NULL UNIQUE,
    coordinator_pubkey TEXT NOT NULL,
    coordinate TEXT NOT NULL,
    trigger_id TEXT NOT NULL,
    "commit" TEXT NOT NULL,
    workflow_path TEXT NOT NULL,
    workflow_sha256 TEXT NOT NULL,
    family TEXT NOT NULL,
    backend TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('queued','active','cancelling','finalizing','concluded','interrupted')),
    revision BIGINT NOT NULL DEFAULT 0 CHECK (revision >= 0),
    binding_doc TEXT NOT NULL,
    plan_doc TEXT NOT NULL,
    queued_at BIGINT NOT NULL,
    started_at BIGINT,
    concluded_at BIGINT,
    conclusion TEXT CHECK (conclusion IN ('success','failure','neutral','cancelled','skipped','timed_out','startup_failure')),
    lease_owner TEXT,
    lease_until BIGINT,
    fence BIGINT NOT NULL DEFAULT 0 CHECK (fence >= 0),
    CHECK ((lease_owner IS NULL) = (lease_until IS NULL))
);
CREATE INDEX IF NOT EXISTS ci_runs_claimable ON ci_runs(state,lease_until,queued_at,run_id);
CREATE INDEX IF NOT EXISTS ci_runs_trigger ON ci_runs(coordinator_pubkey,coordinate,trigger_id);
CREATE TABLE IF NOT EXISTS ci_jobs (
    run_id TEXT NOT NULL,
    job_id TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('pending','allocated','running','accepted','skipped','failed','cancelled','uncertain')),
    versioned_job_doc TEXT NOT NULL,
    wait_until BIGINT,
    result_id TEXT,
    PRIMARY KEY (run_id,job_id)
);
CREATE INDEX IF NOT EXISTS ci_jobs_due ON ci_jobs(state,wait_until,run_id,job_id);
CREATE TABLE IF NOT EXISTS ci_allocations (
    allocation_id TEXT NOT NULL PRIMARY KEY,
    run_id TEXT NOT NULL,
    job_id TEXT NOT NULL,
    attempt BIGINT NOT NULL CHECK (attempt > 0),
    provider TEXT NOT NULL,
    advertisement_id TEXT NOT NULL,
    raw_advertisement BLOB NOT NULL,
    raw_allocation BLOB NOT NULL,
    inbox_relays TEXT NOT NULL,
    result_relays TEXT NOT NULL,
    start_deadline BIGINT NOT NULL,
    completion_deadline BIGINT,
    cleanup_deadline BIGINT,
    accepted_result_id TEXT,
    observed_relay TEXT,
    acknowledged_at BIGINT,
    cancellation_state TEXT NOT NULL,
    capacity_reserved BIGINT NOT NULL DEFAULT 0 CHECK (capacity_reserved >= 0),
    UNIQUE (run_id,job_id,attempt)
);
CREATE INDEX IF NOT EXISTS ci_allocations_capacity ON ci_allocations(provider,advertisement_id) WHERE capacity_reserved > 0;
CREATE INDEX IF NOT EXISTS ci_allocations_start ON ci_allocations(start_deadline) WHERE acknowledged_at IS NULL AND accepted_result_id IS NULL;
CREATE TABLE IF NOT EXISTS ci_edges (
    run_id TEXT NOT NULL,
    job_id TEXT NOT NULL,
    dependency_name TEXT NOT NULL,
    prerequisite_run_id TEXT NOT NULL,
    prerequisite_job_id TEXT,
    prerequisite_step_id TEXT,
    frozen_evidence TEXT,
    PRIMARY KEY (run_id,job_id,dependency_name),
    CHECK (prerequisite_step_id IS NULL OR prerequisite_job_id IS NOT NULL)
);
CREATE INDEX IF NOT EXISTS ci_edges_dependants ON ci_edges(prerequisite_run_id,prerequisite_job_id,prerequisite_step_id);
CREATE TABLE IF NOT EXISTS ci_evidence (
    event_id TEXT NOT NULL PRIMARY KEY,
    run_id TEXT NOT NULL,
    job_id TEXT,
    attempt BIGINT CHECK (attempt > 0),
    allocation_id TEXT,
    evidence_type TEXT NOT NULL,
    signer TEXT NOT NULL,
    raw_event BLOB NOT NULL,
    observed_relay TEXT NOT NULL,
    accepted_at BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS ci_evidence_run ON ci_evidence(run_id,job_id,attempt);
CREATE UNIQUE INDEX IF NOT EXISTS ci_evidence_first_terminal ON ci_evidence(allocation_id) WHERE evidence_type = 'terminal' AND allocation_id IS NOT NULL;
CREATE TABLE IF NOT EXISTS ci_ready_evidence (
    run_id TEXT NOT NULL,
    job_id TEXT NOT NULL,
    attempt BIGINT NOT NULL CHECK (attempt > 0),
    step_id TEXT NOT NULL,
    event_id TEXT NOT NULL,
    PRIMARY KEY (run_id,job_id,attempt,step_id)
);
CREATE INDEX IF NOT EXISTS ci_ready_evidence_event ON ci_ready_evidence(event_id);
CREATE TABLE IF NOT EXISTS ci_control (
    event_id TEXT NOT NULL PRIMARY KEY,
    coordinator_pubkey TEXT NOT NULL,
    coordinate TEXT NOT NULL,
    kind INTEGER NOT NULL,
    author TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    raw_event BLOB NOT NULL,
    source_relay TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ci_control_order ON ci_control(coordinator_pubkey,coordinate,created_at DESC,event_id);
CREATE TABLE IF NOT EXISTS ci_groups (
    coordinator_pubkey TEXT NOT NULL,
    coordinate TEXT NOT NULL,
    group_name TEXT NOT NULL,
    run_id TEXT NOT NULL,
    job_id TEXT,
    owner_order BIGINT NOT NULL CHECK (owner_order >= 0),
    revision BIGINT NOT NULL DEFAULT 0 CHECK (revision >= 0),
    PRIMARY KEY (coordinator_pubkey,coordinate,group_name)
);
CREATE TABLE IF NOT EXISTS ci_secret_frontier (
    coordinate TEXT NOT NULL,
    name TEXT NOT NULL,
    ciphertext BLOB,
    removed BOOLEAN NOT NULL CHECK (removed IN (FALSE, TRUE)),
    key_id TEXT,
    author TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    event_id TEXT NOT NULL,
    advertisement_id TEXT NOT NULL,
    CHECK ((removed AND ciphertext IS NULL AND key_id IS NULL) OR
           (NOT removed AND ciphertext IS NOT NULL AND key_id IS NOT NULL)),
    PRIMARY KEY (coordinate,name)
);
CREATE TABLE IF NOT EXISTS ci_outbox (
    event_id TEXT,
    run_id TEXT,
    transition_revision BIGINT CHECK (transition_revision >= 0),
    destination TEXT NOT NULL,
    payload BLOB NOT NULL,
    next_attempt_at BIGINT NOT NULL,
    attempts BIGINT NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    acknowledged_at BIGINT,
    error_code TEXT CHECK (length(error_code) <= 64),
    CHECK ((event_id IS NOT NULL AND run_id IS NULL AND transition_revision IS NULL) OR
           (event_id IS NULL AND run_id IS NOT NULL AND transition_revision IS NOT NULL))
);
CREATE UNIQUE INDEX IF NOT EXISTS ci_outbox_wire_key ON ci_outbox(event_id,destination) WHERE event_id IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS ci_outbox_gitea_key ON ci_outbox(run_id,transition_revision,destination) WHERE run_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS ci_outbox_due ON ci_outbox(next_attempt_at) WHERE acknowledged_at IS NULL;

CREATE TABLE IF NOT EXISTS ci_nix_secret_grants (
    allocation_id TEXT NOT NULL PRIMARY KEY REFERENCES ci_allocations(allocation_id) ON DELETE CASCADE,
    revision TEXT NOT NULL,
    possibly_sent INTEGER NOT NULL DEFAULT 0 CHECK (possibly_sent IN (0,1)),
    first_token TEXT NOT NULL DEFAULT '',
    first_fence BIGINT NOT NULL DEFAULT 0
);
