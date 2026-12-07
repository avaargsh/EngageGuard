package postgres

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
)

func TestOriginalRuntimeIdentityAtomicAcceptanceCandidate(t *testing.T) {
	store, db := integrationStore(t)
	ctx := context.Background()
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
	legacy, _, err := store.Accept(ctx, identity.TenantID, "legacy", sampleSubmission())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.acceptWithOriginalIdentity(ctx, identity, legacy.SubmissionKey, sampleSubmission()); !errors.Is(err, ErrOriginalIdentityConflict) {
		t.Fatalf("legacy replay must not acquire fabricated provenance: %v", err)
	}
	type result struct {
		op      Operation
		created bool
		err     error
	}
	const callers = 8
	results := make(chan result, callers)
	var wg sync.WaitGroup
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			op, created, err := store.acceptWithOriginalIdentity(ctx, identity, "bound", sampleSubmission())
			results <- result{op, created, err}
		}()
	}
	wg.Wait()
	close(results)
	var original Operation
	createdCount := 0
	for r := range results {
		if r.err != nil || r.op.OperationID == "" {
			t.Fatalf("concurrent acceptance: %+v", r)
		}
		if original.OperationID != "" && r.op != original {
			t.Fatal("duplicate or changed operation")
		}
		original = r.op
		if r.created {
			createdCount++
		}
	}
	if createdCount != 1 {
		t.Fatalf("created=%d", createdCount)
	}
	reopened := recreatePinnedSnapshotStore(t, store, db)
	replayed, created, err := reopened.acceptWithOriginalIdentity(ctx, identity, "bound", sampleSubmission())
	if err != nil || created || replayed != original {
		t.Fatalf("replay after Store recreation: %+v %v %v", replayed, created, err)
	}
	for _, changed := range []originalAdmissionIdentity{
		func() originalAdmissionIdentity {
			v := identity
			v.ActorID = "actor-b"
			return v
		}(),
		func() originalAdmissionIdentity {
			v := identity
			v.WorkloadID = "workload-b"
			return v
		}(),
		func() originalAdmissionIdentity {
			v := identity
			v.SubjectID = "subject-b"
			return v
		}(),
		func() originalAdmissionIdentity {
			v := identity
			v.TrustRootSHA256 = strings.Repeat("b", 64)
			return v
		}(),
		func() originalAdmissionIdentity {
			v := identity
			v.SPIFFEID = "spiffe://platform.example/ns/agents/sa/other"
			return v
		}(),
	} {
		if _, _, err := reopened.acceptWithOriginalIdentity(ctx, changed, "bound", sampleSubmission()); !errors.Is(err, ErrOriginalIdentityConflict) {
			t.Fatalf("changed identity replay accepted: %v", err)
		}
	}
	changedRaw := []byte(strings.Replace(string(sampleSubmission()), "docs/a.txt", "docs/b.txt", 1))
	if _, _, err := reopened.acceptWithOriginalIdentity(ctx, identity, "bound", changedRaw); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed input replay accepted: %v", err)
	}
	if _, err := db.ExecContext(ctx, `CREATE FUNCTION reject_identity_outbox() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'test outbox rollback'; END; $$`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, "CREATE TRIGGER reject_identity_outbox BEFORE INSERT ON guard_outbox_events FOR EACH ROW EXECUTE FUNCTION reject_identity_outbox()"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := reopened.acceptWithOriginalIdentity(ctx, identity, "rollback", sampleSubmission()); err == nil {
		t.Fatal("failed outbox committed acceptance")
	}
	var operations, snapshots, identities, events int
	if err := db.QueryRowContext(ctx, `SELECT
		(SELECT count(*) FROM guard_action_operations),
		(SELECT count(*) FROM guard_accepted_submission_snapshots),
		(SELECT count(*) FROM guard_original_runtime_identities),
		(SELECT count(*) FROM guard_outbox_events)`).Scan(&operations, &snapshots, &identities, &events); err != nil {
		t.Fatal(err)
	}
	if operations != 2 || snapshots != 2 || identities != 1 || events != 2 {
		t.Fatalf("partial commit or duplicate: operations=%d snapshots=%d identities=%d events=%d", operations, snapshots, identities, events)
	}
	t.Log("GUARD_ORIGINAL_IDENTITY_TRANSACTION_CANDIDATE_PASS concurrent=true replay=true changed_identity=denied legacy=denied rollback=true registered=false production=false")
}
