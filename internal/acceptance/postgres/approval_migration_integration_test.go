package postgres

import (
	"context"
	"errors"
	"testing"

	"github.com/avaargsh/EngageGuard/internal/approval"
)

func TestApprovalV19ForwardUpgradeAndDrift(t *testing.T) {
	ctx := context.Background()
	store, db := integrationStore(t)
	op, created, err := store.Accept(ctx, "tenant-a", "approval-v19-upgrade", sampleSubmission())
	if err != nil || !created {
		t.Fatalf("accepted source fixture: %v", err)
	}
	// Simulate a v18 database by removing only the new v19 objects from a
	// disposable schema. All historical migration entries and source data
	// remain exact; this is not a run of a separate deployed v18 binary.
	for _, stmt := range []string{
		"DROP TABLE guard_approval_events",
		"DROP FUNCTION guard_approval_validate_append()",
		"DROP FUNCTION guard_approval_reject_rewrite()",
		"DELETE FROM guard_schema_migrations WHERE version=19",
	} {
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	if err := Migrate(ctx, db); err != nil {
		t.Fatalf("v18 to v19: %v", err)
	}
	if err := Migrate(ctx, db); err != nil {
		t.Fatalf("v19 replay: %v", err)
	}
	got, err := store.ReadAcceptedSubmission(ctx, "tenant-a", op.OperationID)
	if err != nil || got.Operation.OperationID != op.OperationID {
		t.Fatalf("source changed across migration: %v", err)
	}
	var approvals, permits int
	if err := db.QueryRowContext(ctx, "SELECT (SELECT count(*) FROM guard_approval_events),(SELECT count(*) FROM guard_permits)").Scan(&approvals, &permits); err != nil || approvals != 0 || permits != 0 {
		t.Fatalf("migration must not fabricate approval or Permit: %d %d %v", approvals, permits, err)
	}
	var checksum string
	if err := db.QueryRowContext(ctx, "SELECT checksum FROM guard_schema_migrations WHERE version=19").Scan(&checksum); err != nil || len(checksum) != 64 || approval.MigrationSourceV19() == "" {
		t.Fatalf("missing v19 checksum: %v", err)
	}
	if _, err := db.ExecContext(ctx, "ALTER TABLE guard_approval_events DISABLE TRIGGER guard_approval_validate_append"); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(ctx, db); !errors.Is(err, ErrSchemaDrift) {
		t.Fatalf("v19 catalog drift accepted: %v", err)
	}
}
