package postgres

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestOriginalIdentityLegacyAdmissionFenceCandidate(t *testing.T) {
	store, db := integrationStore(t)
	ctx := context.Background()
	legacy, created, err := store.Accept(ctx, "tenant-a", "legacy-before", sampleSubmission())
	if err != nil || !created {
		t.Fatalf("pre-v20 compatibility: %+v %v %v", legacy, created, err)
	}
	replay, created, err := New(db).Accept(ctx, "tenant-a", "legacy-before", sampleSubmission())
	if err != nil || created || replay != legacy {
		t.Fatalf("pre-v20 replay: %+v %v %v", replay, created, err)
	}
	for _, stmt := range strings.Split(originalRuntimeIdentityCandidateDDL, "\n-- statement break\n") {
		if strings.TrimSpace(stmt) != "" {
			if _, err := db.ExecContext(ctx, stmt); err != nil {
				t.Fatal(err)
			}
		}
	}
	identity := originalAdmissionIdentity{
		SchemaVersion: "guard.original-runtime-identity.v1", TenantID: "tenant-a",
		SubjectID: "subject-a", ActorID: "actor-a", WorkloadID: "workload-a", ServiceID: "agent-runtime",
		SPIFFEID: "spiffe://platform.example/ns/agents/sa/agent-runtime", TrustRootSHA256: strings.Repeat("a", 64),
	}
	bound, created, err := store.acceptWithOriginalIdentity(ctx, identity, "bound", sampleSubmission())
	if err != nil || !created {
		t.Fatalf("candidate bound acceptance: %+v %v %v", bound, created, err)
	}
	assertFenced := func(key string, caller *Store) {
		t.Helper()
		op, created, err := caller.Accept(ctx, "tenant-a", key, sampleSubmission())
		if !errors.Is(err, ErrOriginalIdentityConflict) || created || op != (Operation{}) {
			t.Fatalf("legacy admission not fenced for %s: %+v %v %v", key, op, created, err)
		}
	}
	for _, caller := range []*Store{store, New(db)} {
		assertFenced("legacy-before", caller)
		assertFenced("bound", caller)
		assertFenced("unbound-new", caller)
	}
	// Simulate a future registered version and privileged relation loss in a
	// disposable schema. The marker must prevent fallback to old admission.
	if _, err := db.ExecContext(ctx, "INSERT INTO guard_schema_migrations(version,checksum) VALUES (20,$1)", strings.Repeat("a", 64)); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, "DROP TABLE guard_original_runtime_identities"); err != nil {
		t.Fatal(err)
	}
	assertFenced("bound", store)
	assertFenced("unbound-new", New(db))
	if _, _, err := store.acceptWithOriginalIdentity(ctx, identity, "bound", sampleSubmission()); !errors.Is(err, ErrSchemaDrift) {
		t.Fatalf("bound path accepted missing relation: %v", err)
	}
	var operations, snapshots, events int
	if err := db.QueryRowContext(ctx, `SELECT
		(SELECT count(*) FROM guard_action_operations),
		(SELECT count(*) FROM guard_accepted_submission_snapshots),
		(SELECT count(*) FROM guard_outbox_events)`).Scan(&operations, &snapshots, &events); err != nil {
		t.Fatal(err)
	}
	if operations != 2 || snapshots != 2 || events != 2 {
		t.Fatalf("legacy fence caused writes: %d %d %d", operations, snapshots, events)
	}
	t.Log("GUARD_ORIGINAL_IDENTITY_LEGACY_FENCE_CANDIDATE_PASS pre_v20=compatible legacy_replay=denied bound_replay=denied new_unbound=denied registered_missing=denied production=false")
}
