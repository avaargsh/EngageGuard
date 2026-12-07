package postgres

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestOriginalIdentityIndependentDatabaseRolesCandidate(t *testing.T) {
	store, db := integrationStore(t)
	restrictPublicDatabaseTempForPermitTest(t, db)
	ctx := context.Background()
	exec := func(statement string) {
		t.Helper()
		if _, err := db.ExecContext(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	legacy, _, err := store.Accept(ctx, "tenant-a", "legacy-before-reader", sampleSubmission())
	if err != nil {
		t.Fatal(err)
	}
	for _, stmt := range strings.Split(originalRuntimeIdentityCandidateDDL, "\n-- statement break\n") {
		if strings.TrimSpace(stmt) != "" {
			exec(stmt)
		}
	}
	serial := time.Now().UnixNano()
	writerRole := fmt.Sprintf("guard_identity_writer_%d", serial)
	readerRole := fmt.Sprintf("guard_identity_reader_%d", serial)
	login := func(role string) *sql.DB {
		t.Helper()
		passwordBytes := make([]byte, 24)
		if _, err := rand.Read(passwordBytes); err != nil {
			t.Fatal(err)
		}
		password := fmt.Sprintf("%x", passwordBytes)
		exec("CREATE ROLE " + role + " LOGIN PASSWORD '" + password + "'")
		t.Cleanup(func() {
			if _, err := db.ExecContext(context.Background(), "DROP OWNED BY "+role); err != nil {
				t.Error(err)
			}
			if _, err := db.ExecContext(context.Background(), "DROP ROLE "+role); err != nil {
				t.Error(err)
			}
		})
		exec("GRANT USAGE ON SCHEMA " + store.trustedSchema + " TO " + role)
		config, err := pgx.ParseConfig(os.Getenv("GUARD_PG_DSN"))
		if err != nil {
			t.Fatal(err)
		}
		config.User, config.Password = role, password
		config.RuntimeParams["search_path"] = store.trustedSchema
		conn := stdlib.OpenDB(*config)
		t.Cleanup(func() { _ = conn.Close() })
		var session, current string
		if err := conn.QueryRowContext(ctx, "SELECT session_user,current_user").Scan(&session, &current); err != nil || session != role || current != role {
			t.Fatalf("independent LOGIN failed: %q %q %v", session, current, err)
		}
		return conn
	}
	writer, reader := login(writerRole), login(readerRole)
	thirdRole := fmt.Sprintf("guard_identity_other_%d", serial)
	exec("CREATE ROLE " + thirdRole + " NOLOGIN")
	t.Cleanup(func() {
		if _, err := db.ExecContext(context.Background(), "DROP OWNED BY "+thirdRole); err != nil {
			t.Error(err)
		}
		if _, err := db.ExecContext(context.Background(), "DROP ROLE "+thirdRole); err != nil {
			t.Error(err)
		}
	})
	for _, table := range []string{"guard_action_operations", "guard_accepted_submission_snapshots", "guard_original_runtime_identities"} {
		exec("GRANT SELECT, INSERT ON " + table + " TO " + writerRole)
		exec("GRANT SELECT ON " + table + " TO " + readerRole)
	}
	exec("GRANT SELECT ON guard_schema_migrations TO " + writerRole)
	exec("GRANT INSERT ON guard_outbox_events TO " + writerRole)
	verify := func() error {
		return verifyOriginalIdentityRoleSeparationCandidate(ctx, writer, reader, store.trustedSchema, writerRole, readerRole)
	}
	if err := verify(); err != nil {
		t.Fatalf("minimal roles rejected: %v", err)
	}
	if err := verifyOriginalIdentityRoleSeparationCandidate(ctx, db, reader, store.trustedSchema, writerRole, readerRole); !errors.Is(err, ErrOriginalIdentityRoleUnsafe) {
		t.Fatalf("admin pool substituted for writer: %v", err)
	}
	identity := originalAdmissionIdentity{
		SchemaVersion: "guard.original-runtime-identity.v1", TenantID: "tenant-a",
		SubjectID: "subject-a", ActorID: "actor-a", WorkloadID: "workload-a", ServiceID: "agent-runtime",
		SPIFFEID: "spiffe://platform.example/ns/agents/sa/agent-runtime", TrustRootSHA256: strings.Repeat("a", 64),
	}
	writerStore, err := NewWithTrustedSchema(writer, store.trustedSchema)
	if err != nil {
		t.Fatal(err)
	}
	fence := originalIdentityWriterFence{writerRole: writerRole, readerRole: readerRole}
	adapter, err := NewOriginalIdentityCandidateWriter(writer, store.trustedSchema, writerRole, readerRole)
	if err != nil {
		t.Fatal(err)
	}
	op, created, err := adapter.AcceptOriginalIdentity(ctx, identity, "role-bound", sampleSubmission())
	if err != nil || !created {
		t.Fatalf("restricted writer acceptance: %+v %v %v", op, created, err)
	}
	replay, created, err := adapter.AcceptOriginalIdentity(ctx, identity, "role-bound", sampleSubmission())
	if err != nil || created || replay != op {
		t.Fatalf("adapter exact replay: %+v %v %v", replay, created, err)
	}
	changedIdentity := identity
	changedIdentity.ActorID = "changed-actor"
	if got, created, err := adapter.AcceptOriginalIdentity(ctx, changedIdentity, "role-bound", sampleSubmission()); !errors.Is(err, ErrOriginalIdentityConflict) || created || got != (Operation{}) {
		t.Fatalf("adapter identity conflict: %+v %v %v", got, created, err)
	}
	t.Log("GUARD_ORIGINAL_IDENTITY_ADAPTER_CANDIDATE_PASS writer=attested replay=exact changed_identity=denied production=false")
	// The strict candidate must not silently use an administrator or a
	// reader even when its configured schema and identity bytes are valid.
	readerStore, err := NewWithTrustedSchema(reader, store.trustedSchema)
	if err != nil {
		t.Fatal(err)
	}
	for _, candidate := range []*Store{store, readerStore} {
		got, created, err := candidate.acceptWithAttestedOriginalIdentity(ctx, fence, identity, "role-bound", sampleSubmission())
		if !errors.Is(err, ErrOriginalIdentityRoleUnsafe) || created || got != (Operation{}) {
			t.Fatalf("wrong pool accepted: %+v %v %v", got, created, err)
		}
	}
	for _, tc := range []struct {
		change, restore string
	}{
		{"GRANT INSERT ON guard_permits TO " + writerRole, "REVOKE INSERT ON guard_permits FROM " + writerRole},
		{"GRANT SELECT (actor_id) ON guard_original_runtime_identities TO PUBLIC", "REVOKE SELECT (actor_id) ON guard_original_runtime_identities FROM PUBLIC"},
		{"GRANT SELECT ON guard_original_runtime_identities TO " + thirdRole, "REVOKE SELECT ON guard_original_runtime_identities FROM " + thirdRole},
	} {
		exec(tc.change)
		for _, key := range []string{"role-bound", "new-under-role-drift"} {
			got, created, err := writerStore.acceptWithAttestedOriginalIdentity(ctx, fence, identity, key, sampleSubmission())
			if !errors.Is(err, ErrOriginalIdentityRoleUnsafe) || created || got != (Operation{}) {
				t.Fatalf("transaction role drift accepted: %s %+v %v %v", key, got, created, err)
			}
		}
		exec(tc.restore)
		got, created, err := writerStore.acceptWithAttestedOriginalIdentity(ctx, fence, identity, "role-bound", sampleSubmission())
		if err != nil || created || got != op {
			t.Fatalf("transaction role recovery: %+v %v %v", got, created, err)
		}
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
		t.Fatalf("role drift left records: %d %d %d %d", operations, snapshots, identities, events)
	}
	t.Log("GUARD_ORIGINAL_IDENTITY_TX_ROLE_CANDIDATE_PASS wrong_pool=denied replay=denied fresh=denied public=denied third_role=denied restored=true production=false")
	read := func() (acceptedOriginalIdentity, error) {
		return readerStore.readAttestedOriginalIdentity(ctx, fence, op.TenantID, op.OperationID)
	}
	assertOriginal := func() {
		t.Helper()
		got, err := read()
		if err != nil || got.Submission.Operation != op || got.Identity != identity ||
			string(got.Submission.Raw) != string(sampleSubmission()) {
			t.Fatalf("original identity source: %+v %v", got, err)
		}
	}
	assertOriginal()
	assertDenied := func(got acceptedOriginalIdentity, err, want error) {
		t.Helper()
		if !errors.Is(err, want) || got.Submission.Operation != (Operation{}) ||
			len(got.Submission.Raw) != 0 || got.Identity != (originalAdmissionIdentity{}) {
			t.Fatalf("unexpected source evidence: %+v %v (want %v)", got, err, want)
		}
	}
	for _, candidate := range []*Store{store, writerStore} {
		got, err := candidate.readAttestedOriginalIdentity(ctx, fence, op.TenantID, op.OperationID)
		assertDenied(got, err, ErrOriginalIdentityRoleUnsafe)
	}
	got, err := readerStore.readAttestedOriginalIdentity(ctx, fence, "tenant-b", op.OperationID)
	assertDenied(got, err, ErrSnapshotMissing)
	got, err = readerStore.readAttestedOriginalIdentity(ctx, fence, legacy.TenantID, legacy.OperationID)
	assertDenied(got, err, ErrSnapshotMissing)
	got, err = readerStore.readAttestedOriginalIdentity(ctx, fence, op.TenantID, "not-a-uuid")
	assertDenied(got, err, ErrSnapshotMissing)
	for _, tc := range []struct {
		change, restore string
	}{
		{"GRANT UPDATE (actor_id) ON guard_original_runtime_identities TO " + readerRole, "REVOKE UPDATE (actor_id) ON guard_original_runtime_identities FROM " + readerRole},
		{"REVOKE SELECT ON guard_accepted_submission_snapshots FROM " + readerRole, "GRANT SELECT ON guard_accepted_submission_snapshots TO " + readerRole},
		{"GRANT SELECT (actor_id) ON guard_original_runtime_identities TO PUBLIC", "REVOKE SELECT (actor_id) ON guard_original_runtime_identities FROM PUBLIC"},
		{"GRANT SELECT ON guard_original_runtime_identities TO " + thirdRole, "REVOKE SELECT ON guard_original_runtime_identities FROM " + thirdRole},
	} {
		exec(tc.change)
		got, err := read()
		assertDenied(got, err, ErrOriginalIdentityRoleUnsafe)
		exec(tc.restore)
		assertOriginal()
	}
	exec("ALTER TABLE guard_original_runtime_identities DISABLE TRIGGER guard_original_identity_immutable_row")
	got, err = read()
	assertDenied(got, err, ErrSchemaDrift)
	exec("ALTER TABLE guard_original_runtime_identities ENABLE ALWAYS TRIGGER guard_original_identity_immutable_row")
	assertOriginal()
	t.Log("GUARD_ORIGINAL_IDENTITY_READER_CANDIDATE_PASS exact_bytes=true identity=true wrong_pool=denied cross_tenant=denied legacy=denied malformed=denied drift=denied restored=true production=false")
	t.Run("mid_transaction_dcl", func(t *testing.T) {
		runOriginalIdentityDCLBarrier(t, db, writerRole, "guard_outbox_events",
			"INSERT INTO guard_outbox_events",
			"GRANT SELECT ON guard_permits TO "+writerRole,
			"REVOKE SELECT ON guard_permits FROM "+writerRole,
			func(barrierCtx context.Context) error {
				got, created, err := writerStore.acceptWithAttestedOriginalIdentity(barrierCtx, fence, identity, "midtx-dcl", sampleSubmission())
				if created || got != (Operation{}) {
					return fmt.Errorf("writer leaked receipt during role drift: %+v %v", got, created)
				}
				return err
			})
		runOriginalIdentityDCLBarrier(t, db, readerRole, "guard_action_operations",
			"JOIN guard_original_runtime_identities i",
			"GRANT SELECT ON guard_permits TO "+readerRole,
			"REVOKE SELECT ON guard_permits FROM "+readerRole,
			func(barrierCtx context.Context) error {
				got, err := readerStore.readAttestedOriginalIdentity(barrierCtx, fence, op.TenantID, op.OperationID)
				if got.Submission.Operation != (Operation{}) || len(got.Submission.Raw) != 0 || got.Identity != (originalAdmissionIdentity{}) {
					return fmt.Errorf("reader leaked evidence during role drift: %+v", got)
				}
				return err
			})
		var actualOperations, actualSnapshots, actualIdentities, actualEvents int
		if err := db.QueryRowContext(ctx, `SELECT
			(SELECT count(*) FROM guard_action_operations),
			(SELECT count(*) FROM guard_accepted_submission_snapshots),
			(SELECT count(*) FROM guard_original_runtime_identities),
			(SELECT count(*) FROM guard_outbox_events)`).Scan(&actualOperations, &actualSnapshots, &actualIdentities, &actualEvents); err != nil {
			t.Fatal(err)
		}
		if actualOperations != operations || actualSnapshots != snapshots || actualIdentities != identities || actualEvents != events {
			t.Fatalf("mid-transaction drift changed ledger counts: %d %d %d %d", actualOperations, actualSnapshots, actualIdentities, actualEvents)
		}
		got, created, err := writerStore.acceptWithAttestedOriginalIdentity(ctx, fence, identity, "role-bound", sampleSubmission())
		if err != nil || created || got != op {
			t.Fatalf("writer did not recover after role restore: %+v %v %v", got, created, err)
		}
		assertOriginal()
		t.Log("GUARD_ORIGINAL_IDENTITY_MIDTX_DCL_CANDIDATE_PASS real_lock=true writer_postflight=denied reader_postflight=denied rollback=true evidence=empty restored=true production=false")
	})
	var actor string
	if err := reader.QueryRowContext(ctx, "SELECT actor_id FROM guard_original_runtime_identities WHERE tenant_id=$1 AND operation_id=$2", op.TenantID, op.OperationID).Scan(&actor); err != nil || actor != identity.ActorID {
		t.Fatalf("restricted reader: %q %v", actor, err)
	}
	for _, probe := range []struct {
		db        *sql.DB
		statement string
	}{
		{reader, "INSERT INTO guard_original_runtime_identities DEFAULT VALUES"},
		{reader, "UPDATE guard_original_runtime_identities SET actor_id='changed'"},
		{reader, "DELETE FROM guard_original_runtime_identities"},
		{reader, "TRUNCATE guard_original_runtime_identities"},
		{writer, "UPDATE guard_original_runtime_identities SET actor_id='changed'"},
		{writer, "INSERT INTO guard_permits DEFAULT VALUES"},
		{writer, "CREATE TEMP TABLE guard_original_runtime_identities(id int)"},
		{reader, "CREATE TEMP TABLE guard_original_runtime_identities(id int)"},
	} {
		_, err := probe.db.ExecContext(ctx, probe.statement)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
			t.Fatalf("expected SQLSTATE 42501 for %s: %v", probe.statement, err)
		}
	}
	for _, tc := range []struct {
		change, restore string
	}{
		{"GRANT USAGE ON SCHEMA " + store.trustedSchema + " TO PUBLIC", "REVOKE USAGE ON SCHEMA " + store.trustedSchema + " FROM PUBLIC"},
		{"GRANT SELECT ON guard_original_runtime_identities TO PUBLIC", "REVOKE SELECT ON guard_original_runtime_identities FROM PUBLIC"},
		{"GRANT SELECT (actor_id) ON guard_original_runtime_identities TO PUBLIC", "REVOKE SELECT (actor_id) ON guard_original_runtime_identities FROM PUBLIC"},
		{"GRANT SELECT ON guard_original_runtime_identities TO " + thirdRole, "REVOKE SELECT ON guard_original_runtime_identities FROM " + thirdRole},
		{"GRANT UPDATE (actor_id) ON guard_original_runtime_identities TO " + thirdRole, "REVOKE UPDATE (actor_id) ON guard_original_runtime_identities FROM " + thirdRole},
		{"GRANT UPDATE (actor_id) ON guard_original_runtime_identities TO " + readerRole, "REVOKE UPDATE (actor_id) ON guard_original_runtime_identities FROM " + readerRole},
		{"GRANT INSERT ON guard_permits TO " + writerRole, "REVOKE INSERT ON guard_permits FROM " + writerRole},
		{"REVOKE SELECT ON guard_original_runtime_identities FROM " + readerRole, "GRANT SELECT ON guard_original_runtime_identities TO " + readerRole},
		{"GRANT SELECT (event_type) ON guard_outbox_events TO " + readerRole, "REVOKE SELECT (event_type) ON guard_outbox_events FROM " + readerRole},
		{"GRANT TEMPORARY ON DATABASE guard_ci TO " + writerRole, "REVOKE TEMPORARY ON DATABASE guard_ci FROM " + writerRole},
	} {
		exec(tc.change)
		if err := verify(); !errors.Is(err, ErrOriginalIdentityRoleUnsafe) {
			t.Fatalf("role drift accepted: %s: %v", tc.change, err)
		}
		exec(tc.restore)
		if err := verify(); err != nil {
			t.Fatalf("restored role rejected: %v", err)
		}
	}
	t.Log("GUARD_ORIGINAL_IDENTITY_ROLE_CANDIDATE_PASS independent_login=true writer=accepted reader=read_only temp=denied permit=denied drift=denied public=denied third_role=denied restored=true production=false")
}
