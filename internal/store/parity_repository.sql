CREATE TABLE IF NOT EXISTS repo_feed (
    accepted_seq INTEGER PRIMARY KEY AUTOINCREMENT,
    transition_id TEXT NOT NULL UNIQUE,
    coordinate TEXT NOT NULL,
    event_id TEXT NOT NULL,
    visible BOOLEAN NOT NULL CHECK (visible IN (FALSE, TRUE)),
    recorded_at BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS repo_admission (
    event_id TEXT NOT NULL PRIMARY KEY,
    coordinate TEXT NOT NULL,
    kind INTEGER NOT NULL,
    created_at BIGINT NOT NULL,
    raw_event BLOB NOT NULL,
    phase TEXT NOT NULL CHECK (phase IN ('intent','held','active','holding','suppressed','expired','rejected')),
    disposition TEXT NOT NULL CHECK (disposition IN ('','listed','maintainer','archive')),
    generation BIGINT NOT NULL DEFAULT 0 CHECK (generation >= 0),
    accepted_seq BIGINT UNIQUE CHECK (accepted_seq > 0),
    received_at BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS repo_admission_phase ON repo_admission(phase, received_at, event_id);
CREATE INDEX IF NOT EXISTS repo_admission_coordinate_revision ON repo_admission(coordinate, kind, created_at DESC, event_id);
CREATE TABLE IF NOT EXISTS repo_event_index (
    coordinate TEXT NOT NULL,
    event_id TEXT NOT NULL,
    replacement_key TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    accepted_seq BIGINT NOT NULL CHECK (accepted_seq > 0),
    visible BOOLEAN NOT NULL CHECK (visible IN (FALSE, TRUE)),
    source_relay TEXT NOT NULL,
    parent_ids TEXT NOT NULL,
    PRIMARY KEY (coordinate,event_id)
);
CREATE INDEX IF NOT EXISTS repo_event_replacement ON repo_event_index(coordinate,replacement_key,created_at DESC,event_id);
CREATE INDEX IF NOT EXISTS repo_event_sequence ON repo_event_index(accepted_seq);
CREATE INDEX IF NOT EXISTS repo_event_visibility ON repo_event_index(event_id,visible);
CREATE TABLE IF NOT EXISTS repo_feed_offsets (
    consumer TEXT NOT NULL PRIMARY KEY,
    accepted_seq BIGINT NOT NULL DEFAULT 0 CHECK (accepted_seq >= 0)
);
CREATE TABLE IF NOT EXISTS repo_feed_deferred (
    consumer TEXT NOT NULL,
    accepted_seq INTEGER NOT NULL REFERENCES repo_feed(accepted_seq) ON DELETE CASCADE,
    coordinate TEXT NOT NULL,
    due_at BIGINT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (consumer,accepted_seq)
);
CREATE INDEX IF NOT EXISTS repo_feed_deferred_coordinate ON repo_feed_deferred(consumer,coordinate,accepted_seq);
CREATE TABLE IF NOT EXISTS repo_native_pull_repair (
    gitea_repo_id INTEGER NOT NULL PRIMARY KEY CHECK (gitea_repo_id > 0),
    refused BOOLEAN NOT NULL DEFAULT FALSE CHECK (refused IN (FALSE, TRUE))
);
CREATE TABLE IF NOT EXISTS relay_sync_frontiers (
    relay_url TEXT NOT NULL,
    filter_hash TEXT NOT NULL,
    since_ts BIGINT NOT NULL,
    until_ts BIGINT,
    boundary_ids TEXT NOT NULL,
    history_complete BOOLEAN NOT NULL DEFAULT FALSE CHECK (history_complete IN (FALSE, TRUE)),
    updated_at BIGINT NOT NULL,
    PRIMARY KEY (relay_url,filter_hash)
);
CREATE TABLE IF NOT EXISTS git_hydration (
    coordinate TEXT NOT NULL PRIMARY KEY,
    generation BIGINT NOT NULL DEFAULT 0 CHECK (generation >= 0),
    next_attempt_at BIGINT NOT NULL,
    attempt_count BIGINT NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
    demand_revision BIGINT NOT NULL DEFAULT 0 CHECK (demand_revision >= 0)
);
CREATE INDEX IF NOT EXISTS git_hydration_due ON git_hydration(next_attempt_at,coordinate);
CREATE TABLE IF NOT EXISTS repo_lifecycle (
    coordinate TEXT NOT NULL PRIMARY KEY,
    generation BIGINT NOT NULL DEFAULT 0 CHECK (generation >= 0),
    visibility TEXT NOT NULL CHECK (visibility IN ('pending','active','parked')),
    disposition TEXT NOT NULL CHECK (disposition IN ('','listed','maintainer','archive')),
    active_announcement_id TEXT,
    active_state_id TEXT,
    revival_cutoff BIGINT
);
CREATE TABLE IF NOT EXISTS repo_tombstones (
    type TEXT NOT NULL,
    author TEXT NOT NULL,
    target TEXT NOT NULL,
    request_id TEXT NOT NULL,
    cutoff BIGINT NOT NULL,
    relay_scope TEXT NOT NULL,
    expires_at BIGINT NOT NULL,
    PRIMARY KEY (type,author,target,request_id)
);
CREATE INDEX IF NOT EXISTS repo_tombstones_lookup ON repo_tombstones(author,target,expires_at);
CREATE INDEX IF NOT EXISTS repo_tombstones_expiry ON repo_tombstones(expires_at);
CREATE TABLE IF NOT EXISTS repo_history (
    event_id TEXT NOT NULL PRIMARY KEY,
    coordinate TEXT NOT NULL,
    kind INTEGER NOT NULL,
    created_at BIGINT NOT NULL,
    raw_event BLOB NOT NULL,
    expires_at BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS repo_history_versions ON repo_history(coordinate,kind,created_at DESC,event_id);
CREATE INDEX IF NOT EXISTS repo_history_expiry ON repo_history(expires_at);
CREATE TABLE IF NOT EXISTS repo_holding (
    event_id TEXT NOT NULL PRIMARY KEY,
    coordinate TEXT NOT NULL,
    reason TEXT NOT NULL,
    parked_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL,
    archive_path TEXT
);
CREATE INDEX IF NOT EXISTS repo_holding_coordinate ON repo_holding(coordinate);
CREATE INDEX IF NOT EXISTS repo_holding_expiry ON repo_holding(expires_at);
CREATE TABLE IF NOT EXISTS grasp06_submissions (
    event_id TEXT NOT NULL PRIMARY KEY,
    submitter TEXT NOT NULL,
    identifier TEXT NOT NULL,
    "commit" TEXT NOT NULL,
    target_coordinate TEXT,
    phase TEXT NOT NULL CHECK (phase IN ('staged','promoting','active','expired')),
    expires_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS grasp06_scratch ON grasp06_submissions(submitter,identifier,phase);
CREATE INDEX IF NOT EXISTS grasp06_expiry ON grasp06_submissions(phase,expires_at);
-- Unsigned candidates compete only within bounded scratch quota, never for
-- the signed submission's event ID binding.
CREATE TABLE IF NOT EXISTS grasp06_candidates (
    stage_key TEXT NOT NULL PRIMARY KEY,
    event_id TEXT NOT NULL,
    submitter TEXT NOT NULL,
    identifier TEXT NOT NULL,
    "commit" TEXT NOT NULL,
    expires_at BIGINT NOT NULL,
    UNIQUE (submitter,identifier,event_id,"commit")
);
CREATE INDEX IF NOT EXISTS grasp06_candidate_expiry ON grasp06_candidates(expires_at);
CREATE TABLE IF NOT EXISTS grasp06_admissions (event_id TEXT NOT NULL PRIMARY KEY);
INSERT OR IGNORE INTO grasp06_admissions SELECT event_id FROM grasp06_submissions WHERE target_coordinate IS NOT NULL;
INSERT OR IGNORE INTO grasp06_candidates (stage_key,event_id,submitter,identifier,"commit",expires_at)
 SELECT event_id,event_id,submitter,identifier,"commit",expires_at FROM grasp06_submissions WHERE phase='staged' AND target_coordinate IS NULL;
DELETE FROM grasp06_submissions WHERE target_coordinate IS NULL AND phase IN ('staged','expired');
CREATE TABLE IF NOT EXISTS blossom_refs (
    event_id TEXT NOT NULL,
    digest TEXT NOT NULL,
    coordinate TEXT NOT NULL,
    pool TEXT NOT NULL CHECK (pool IN ('member','nonmember')),
    PRIMARY KEY (event_id,digest)
);
CREATE INDEX IF NOT EXISTS blossom_refs_digest ON blossom_refs(digest,pool);
CREATE INDEX IF NOT EXISTS blossom_refs_coordinate ON blossom_refs(coordinate);
CREATE TABLE IF NOT EXISTS blossom_blobs (
    digest TEXT NOT NULL PRIMARY KEY,
    verified_bytes BIGINT NOT NULL DEFAULT 0 CHECK (verified_bytes >= 0),
    state TEXT NOT NULL CHECK (state IN ('pending','retained','releasing')),
    last_seen_at BIGINT NOT NULL,
    next_attempt_at BIGINT NOT NULL,
    attempts BIGINT NOT NULL DEFAULT 0 CHECK (attempts >= 0)
);
CREATE INDEX IF NOT EXISTS blossom_blobs_due ON blossom_blobs(state,next_attempt_at,digest);
CREATE INDEX IF NOT EXISTS blossom_blobs_age ON blossom_blobs(state,last_seen_at,digest);
