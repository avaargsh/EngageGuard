package postgres

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestOriginalIdentityCatalogDriftCandidate(t *testing.T) {
	store, db := integrationStore(t)
	ctx := context.Background()
	exec := func(statement string) {
		t.Helper()
		if _, err := db.ExecContext(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	for _, stmt := range strings.Split(originalRuntimeIdentityCandidateDDL, "\n-- statement break\n") {
		if strings.TrimSpace(stmt) != "" {
			exec(stmt)
		}
	}
	identity := originalAdmissionIdentity{
		SchemaVersion: "guard.original-runtime-identity.v1", TenantID: "tenant-a",
		SubjectID: "subject-a", ActorID: "actor-a", WorkloadID: "workload-a", ServiceID: "agent-runtime",
		SPIFFEID: "spiffe://platform.example/ns/agents/sa/agent-runtime", TrustRootSHA256: strings.Repeat("a", 64),
	}
	original, created, err := store.acceptWithOriginalIdentity(ctx, identity, "original", sampleSubmission())
	if err != nil || !created {
		t.Fatalf("original acceptance: %+v %v %v", original, created, err)
	}
	for _, tc := range []struct {
		name    string
		damage  string
		restore string
	}{
		{"row_disabled", "ALTER TABLE guard_original_runtime_identities DISABLE TRIGGER guard_original_identity_immutable_row", "ALTER TABLE guard_original_runtime_identities ENABLE ALWAYS TRIGGER guard_original_identity_immutable_row"},
		{"truncate_origin_only", "ALTER TABLE guard_original_runtime_identities ENABLE TRIGGER guard_original_identity_immutable_truncate", "ALTER TABLE guard_original_runtime_identities ENABLE ALWAYS TRIGGER guard_original_identity_immutable_truncate"},
		{"snapshot_fk_missing", "ALTER TABLE guard_original_runtime_identities DROP CONSTRAINT guard_original_identity_snapshot_fk", "ALTER TABLE guard_original_runtime_identities ADD CONSTRAINT guard_original_identity_snapshot_fk FOREIGN KEY (tenant_id,operation_id) REFERENCES guard_accepted_submission_snapshots(tenant_id,operation_id)"},
		{"operation_fk_missing", "ALTER TABLE guard_original_runtime_identities DROP CONSTRAINT guard_original_identity_operation_fk", "ALTER TABLE guard_original_runtime_identities ADD CONSTRAINT guard_original_identity_operation_fk FOREIGN KEY (tenant_id,submission_key,submission_digest,operation_id) REFERENCES guard_action_operations(tenant_id,submission_key,submission_digest,operation_id)"},
		{"shared_function_replaced", "CREATE OR REPLACE FUNCTION guard_reject_snapshot_mutation() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NULL; END; $$", "CREATE OR REPLACE FUNCTION guard_reject_snapshot_mutation() RETURNS trigger LANGUAGE plpgsql AS $$\nBEGIN\n    RAISE EXCEPTION 'accepted Guard submission snapshots are immutable';\nEND;\n$$"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			exec(tc.damage)
			for _, key := range []string{"original", "new-under-drift"} {
				op, created, err := store.acceptWithOriginalIdentity(ctx, identity, key, sampleSubmission())
				if !errors.Is(err, ErrSchemaDrift) || created || op != (Operation{}) {
					t.Fatalf("drift not fenced for %s: %+v %v %v", key, op, created, err)
				}
			}
			exec(tc.restore)
			op, created, err := store.acceptWithOriginalIdentity(ctx, identity, "original", sampleSubmission())
			if err != nil || created || op != original {
				t.Fatalf("restored catalog replay: %+v %v %v", op, created, err)
			}
		})
	}
	var operations, identities int
	if err := db.QueryRowContext(ctx, "SELECT (SELECT count(*) FROM guard_action_operations), (SELECT count(*) FROM guard_original_runtime_identities)").Scan(&operations, &identities); err != nil {
		t.Fatal(err)
	}
	if operations != 1 || identities != 1 {
		t.Fatalf("drift created records: %d %d", operations, identities)
	}
	t.Log("GUARD_ORIGINAL_IDENTITY_CATALOG_CANDIDATE_PASS trigger=denied fk=denied shared_function=denied restored=true production=false")
}
