package postgres

import (
	"context"
	_ "embed"
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

// Candidate-only DDL. Migrate intentionally does not register it until
// the atomic authenticated acceptance writer and catalog attestation exist.
//
//go:embed schema_original_runtime_identity_v20.sql
var originalRuntimeIdentityCandidateDDL string

func TestOriginalRuntimeIdentitySchemaCandidate(t *testing.T) {
	store, db := integrationStore(t)
	ctx := context.Background()
	op, created, err := store.Accept(ctx, "tenant-a", "legacy-operation", sampleSubmission())
	if err != nil || !created {
		t.Fatalf("legacy operation: %+v %v %v", op, created, err)
	}
	fresh, created, err := store.Accept(ctx, "tenant-a", "candidate-operation", sampleSubmission())
	if err != nil || !created {
		t.Fatalf("candidate operation fixture: %+v %v %v", fresh, created, err)
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	for _, statement := range strings.Split(originalRuntimeIdentityCandidateDDL, "\n-- statement break\n") {
		if strings.TrimSpace(statement) != "" {
			if _, err := tx.ExecContext(ctx, statement); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	count := func() int {
		t.Helper()
		var n int
		if err := db.QueryRowContext(ctx, "SELECT count(*) FROM guard_original_runtime_identities").Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if count() != 0 {
		t.Fatal("candidate fabricated original identities for historical operations")
	}
	const insert = `INSERT INTO guard_original_runtime_identities
	    (tenant_id,operation_id,submission_key,submission_digest,identity_schema,subject_id,actor_id,workload_id,service_id,spiffe_id,trust_root_sha256)
	    VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`
	args := []any{fresh.TenantID, fresh.OperationID, fresh.SubmissionKey, fresh.SubmissionDigest,
		"guard.original-runtime-identity.v1", "runtime-subject", "runtime-actor", "runtime-workload",
		"agent-runtime", "spiffe://platform.example/ns/agents/sa/agent-runtime", strings.Repeat("a", 64)}
	expectSQLState := func(want string, err error) {
		t.Helper()
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != want {
			t.Fatalf("expected SQLSTATE %s, got %v", want, err)
		}
	}
	for _, tc := range []struct {
		name  string
		index int
		value string
		state string
	}{
		{"tenant", 0, "tenant-b", "23503"},
		{"operation", 1, "11111111-1111-4111-8111-111111111111", "23503"},
		{"key", 2, "wrong-key", "23503"},
		{"digest", 3, strings.Repeat("b", 64), "23503"},
		{"schema", 4, "unknown.v2", "23514"},
		{"subject", 5, "", "23514"},
		{"actor", 6, "invalid actor", "23514"},
		{"workload", 7, "", "23514"},
		{"service", 8, "reviewer", "23514"},
		{"spiffe", 9, "https://platform.example/ns/agents/sa/agent-runtime", "23514"},
		{"root", 10, strings.Repeat("A", 64), "23514"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := append([]any(nil), args...)
			changed[tc.index] = tc.value
			_, err := db.ExecContext(ctx, insert, changed...)
			expectSQLState(tc.state, err)
		})
	}
	if count() != 0 {
		t.Fatal("invalid identity rows committed")
	}
	// Direct SQL is a fixture for DDL constraints, not a supported writer.
	if _, err := db.ExecContext(ctx, insert, args...); err != nil {
		t.Fatal(err)
	}
	_, err = db.ExecContext(ctx, insert, args...)
	expectSQLState("23505", err)
	for _, statement := range []string{
		"UPDATE guard_original_runtime_identities SET actor_id='changed'",
		"DELETE FROM guard_original_runtime_identities",
		"TRUNCATE guard_original_runtime_identities",
	} {
		_, err := db.ExecContext(ctx, statement)
		expectSQLState("P0001", err)
	}
	var always int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM pg_catalog.pg_trigger
		WHERE tgrelid='guard_original_runtime_identities'::regclass AND NOT tgisinternal
		  AND tgenabled='A'`).Scan(&always); err != nil || always != 2 {
		t.Fatalf("immutable trigger state=%d err=%v", always, err)
	}
	var actor, workload string
	if err := db.QueryRowContext(ctx, "SELECT actor_id,workload_id FROM guard_original_runtime_identities WHERE tenant_id=$1 AND operation_id=$2",
		fresh.TenantID, fresh.OperationID).Scan(&actor, &workload); err != nil || actor != "runtime-actor" || workload != "runtime-workload" || count() != 1 {
		t.Fatalf("original identity changed: %s %s %v", actor, workload, err)
	}
	var legacy int
	if err := db.QueryRowContext(ctx, "SELECT count(*) FROM guard_original_runtime_identities WHERE operation_id=$1", op.OperationID).Scan(&legacy); err != nil || legacy != 0 {
		t.Fatalf("historical identity fabricated: %d %v", legacy, err)
	}
	t.Log("GUARD_ORIGINAL_IDENTITY_SCHEMA_CANDIDATE_PASS tuple_binding=true immutable=true legacy_unbound=true registered=false production=false")
}
