package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

// Disposable PostgreSQL roles demonstrate the actual database permission
// boundary. The role grants in this fixture are NOT a production rollout or
// a substitute for an independently authenticated Permit issuer.
func TestPermitIssuerAndClaimerRoleSeparation(t *testing.T) {
	_, db := integrationStore(t)
	restrictPublicDatabaseTempForPermitTest(t, db)
	ctx := context.Background()
	var schema string
	if err := db.QueryRowContext(ctx, "SELECT current_schema()").Scan(&schema); err != nil {
		t.Fatal(err)
	}
	serial := time.Now().UnixNano()
	issuer := fmt.Sprintf("guard_issuer_%d", serial)
	claimer := fmt.Sprintf("guard_claimer_%d", serial)
	group := fmt.Sprintf("guard_role_group_%d", serial)
	if _, err := db.ExecContext(ctx, "CREATE ROLE "+group+" NOLOGIN"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = db.ExecContext(context.Background(), "REVOKE "+group+" FROM "+issuer)
		_, _ = db.ExecContext(context.Background(), "DROP ROLE "+group)
	})
	for _, role := range []string{issuer, claimer} {
		if _, err := db.ExecContext(ctx, "CREATE ROLE "+role+" NOLOGIN"); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_, _ = db.ExecContext(context.Background(), "DROP OWNED BY "+role)
			_, _ = db.ExecContext(context.Background(), "DROP ROLE "+role)
		})
	}
	for _, grant := range []string{
		"GRANT USAGE ON SCHEMA " + schema + " TO " + issuer + ", " + claimer,
		"GRANT SELECT, INSERT ON guard_permits TO " + issuer,
		"GRANT SELECT, INSERT ON guard_permit_authority_evidence TO " + issuer,
		"GRANT SELECT ON guard_action_operations TO " + issuer,
		"GRANT SELECT ON guard_accepted_submission_snapshots TO " + issuer,
		"GRANT SELECT ON guard_permits TO " + claimer,
		"GRANT SELECT ON guard_permit_authority_evidence TO " + claimer,
		"GRANT SELECT (tenant_id,permit_id,prior_state) ON guard_permit_revocations TO " + claimer,
		"GRANT SELECT (tenant_id,operation_id,permit_id,attempt_id,action_hash) ON guard_operation_unknown_events TO " + claimer,
		"GRANT UPDATE (state, claimed_at) ON guard_permits TO " + claimer,
		"GRANT SELECT, INSERT ON guard_operation_intents TO " + claimer,
		"GRANT SELECT, INSERT ON guard_execution_audit TO " + claimer,
	} {
		if _, err := db.ExecContext(ctx, grant); err != nil {
			t.Fatalf("fixture grant %q: %v", grant, err)
		}
	}
	if err := VerifyPermitRoleSeparation(ctx, db, schema, issuer, claimer); err != nil {
		t.Fatalf("correctly segregated roles failed admission: %v", err)
	}

	// The deferred v14 trigger reads revocation selectors under invoker
	// rights at commit; missing one selector makes valid claims impossible.
	for _, tc := range []struct{ grant, restore string }{
		{"REVOKE SELECT (prior_state) ON guard_permit_revocations FROM " + claimer, "GRANT SELECT (prior_state) ON guard_permit_revocations TO " + claimer},
		{"GRANT SELECT (reason) ON guard_permit_revocations TO " + claimer, "REVOKE SELECT (reason) ON guard_permit_revocations FROM " + claimer},
		{"GRANT SELECT ON guard_permit_revocations TO " + claimer, "REVOKE SELECT ON guard_permit_revocations FROM " + claimer},
	} {
		if _, err := db.ExecContext(ctx, tc.grant); err != nil {
			t.Fatal(err)
		}
		if err := VerifyPermitRoleSeparation(ctx, db, schema, issuer, claimer); !errors.Is(err, ErrPermitRoleUnsafe) {
			t.Fatalf("bad revocation projection accepted: %v", err)
		}
		if _, err := db.ExecContext(ctx, tc.restore); err != nil {
			t.Fatal(err)
		}
		// A table-level REVOKE may also remove explicit column grants.
		if _, err := db.ExecContext(ctx, "GRANT SELECT (tenant_id,permit_id,prior_state) ON guard_permit_revocations TO "+claimer); err != nil {
			t.Fatal(err)
		}
		if err := VerifyPermitRoleSeparation(ctx, db, schema, issuer, claimer); err != nil {
			t.Fatal(err)
		}
	}
	// v15 also requires the exact five selectors from the UNKNOWN journal.
	for _, tc := range []struct{ drift, restore string }{
		{"REVOKE SELECT (action_hash) ON guard_operation_unknown_events FROM " + claimer, "GRANT SELECT (action_hash) ON guard_operation_unknown_events TO " + claimer},
		{"GRANT SELECT (reason) ON guard_operation_unknown_events TO " + claimer, "REVOKE SELECT (reason) ON guard_operation_unknown_events FROM " + claimer},
		{"GRANT SELECT (attempt_id) ON guard_operation_unknown_events TO " + claimer + " WITH GRANT OPTION", "REVOKE GRANT OPTION FOR SELECT (attempt_id) ON guard_operation_unknown_events FROM " + claimer},
	} {
		if _, err := db.ExecContext(ctx, tc.drift); err != nil {
			t.Fatal(err)
		}
		if err := VerifyPermitRoleSeparation(ctx, db, schema, issuer, claimer); !errors.Is(err, ErrPermitRoleUnsafe) {
			t.Fatalf("unsafe UNKNOWN projection accepted: %v", err)
		}
		if _, err := db.ExecContext(ctx, tc.restore); err != nil {
			t.Fatal(err)
		}
		if err := VerifyPermitRoleSeparation(ctx, db, schema, issuer, claimer); err != nil {
			t.Fatal(err)
		}
	}
	// Authority evidence is part of the issuer/claimer boundary. Missing a
	// required read/write grant must fail closed before either worker starts.
	if _, err := db.ExecContext(ctx, "REVOKE INSERT ON guard_permit_authority_evidence FROM "+issuer); err != nil {
		t.Fatal(err)
	}
	if err := VerifyPermitRoleSeparation(ctx, db, schema, issuer, claimer); !errors.Is(err, ErrPermitRoleUnsafe) {
		t.Fatalf("issuer missing authority-evidence INSERT was accepted: %v", err)
	}
	if _, err := db.ExecContext(ctx, "GRANT INSERT ON guard_permit_authority_evidence TO "+issuer); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, "REVOKE SELECT ON guard_permit_authority_evidence FROM "+claimer); err != nil {
		t.Fatal(err)
	}
	if err := VerifyPermitRoleSeparation(ctx, db, schema, issuer, claimer); !errors.Is(err, ErrPermitRoleUnsafe) {
		t.Fatalf("claimer missing authority-evidence SELECT was accepted: %v", err)
	}
	if _, err := db.ExecContext(ctx, "GRANT SELECT ON guard_permit_authority_evidence TO "+claimer); err != nil {
		t.Fatal(err)
	}
	if err := VerifyPermitRoleSeparation(ctx, db, schema, issuer, claimer); err != nil {
		t.Fatalf("restored authority-evidence grants still rejected: %v", err)
	}

	// The issuer's accepted-source access is read-only, not FOR SHARE /
	// UPDATE. A valid separate admission record remains observable.
	store := New(db)
	op, created, err := store.Accept(ctx, "tenant-a", "role-audit-source", sampleSubmission())
	if err != nil || !created {
		t.Fatalf("source acceptance fixture: created=%t err=%v", created, err)
	}
	readTx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := readTx.ExecContext(ctx, "SET LOCAL ROLE "+issuer); err != nil {
		t.Fatal(err)
	}
	var status string
	err = readTx.QueryRowContext(ctx, `
		SELECT o.status
		FROM guard_action_operations o
		JOIN guard_accepted_submission_snapshots s
		  ON s.tenant_id=o.tenant_id AND s.operation_id=o.operation_id
		WHERE o.tenant_id=$1 AND o.operation_id=$2::uuid
	`, "tenant-a", op.OperationID).Scan(&status)
	if err != nil || status != "ACCEPTED" {
		t.Fatalf("least-privilege issuer cannot read accepted source: status=%q err=%v", status, err)
	}
	if err := readTx.Rollback(); err != nil {
		t.Fatal(err)
	}

	// Attempt an actual SQL Permit INSERT as the claimer, rather than
	// relying only on introspection of pg_catalog grants.
	tx, err := db.BeginTx(ctx, &sql.TxOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "SET LOCAL ROLE "+claimer); err != nil {
		t.Fatalf("cannot assume disposable claim role: %v", err)
	}
	_, err = tx.ExecContext(ctx, "INSERT INTO guard_permits DEFAULT VALUES")
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
		t.Fatalf("claimer direct Permit issue must fail with SQLSTATE 42501: %v", err)
	}
	_ = tx.Rollback()

	// Privilege drift must be detected before a real issuer/claimer starts.
	for _, tc := range []struct {
		name, grant, revoke string
	}{
		{"claimer gained Permit INSERT",
			"GRANT INSERT ON guard_permits TO " + claimer,
			"REVOKE INSERT ON guard_permits FROM " + claimer},
		{"issuer gained database TEMP",
			"GRANT TEMPORARY ON DATABASE guard_ci TO " + issuer,
			"REVOKE TEMPORARY ON DATABASE guard_ci FROM " + issuer},
		{"claimer gained database CREATE",
			"GRANT CREATE ON DATABASE guard_ci TO " + claimer,
			"REVOKE CREATE ON DATABASE guard_ci FROM " + claimer},
		{"claimer gained Permit identity UPDATE",
			"GRANT UPDATE (action_hash) ON guard_permits TO " + claimer,
			"REVOKE UPDATE (action_hash) ON guard_permits FROM " + claimer},
		{"issuer gained CLAIMED-state UPDATE",
			"GRANT UPDATE (state) ON guard_permits TO " + issuer,
			"REVOKE UPDATE (state) ON guard_permits FROM " + issuer},
		{"issuer gained Permit expiry column UPDATE",
			"GRANT UPDATE (expires_at) ON guard_permits TO " + issuer,
			"REVOKE UPDATE (expires_at) ON guard_permits FROM " + issuer},
		{"claimer gained Permit column INSERT",
			"GRANT INSERT (state) ON guard_permits TO " + claimer,
			"REVOKE INSERT (state) ON guard_permits FROM " + claimer},
		{"issuer gained authority-evidence UPDATE",
			"GRANT UPDATE (risk_revision) ON guard_permit_authority_evidence TO " + issuer,
			"REVOKE UPDATE (risk_revision) ON guard_permit_authority_evidence FROM " + issuer},
		{"claimer gained authority-evidence INSERT",
			"GRANT INSERT ON guard_permit_authority_evidence TO " + claimer,
			"REVOKE INSERT ON guard_permit_authority_evidence FROM " + claimer},
		{"issuer gained audit INSERT",
			"GRANT INSERT ON guard_execution_audit TO " + issuer,
			"REVOKE INSERT ON guard_execution_audit FROM " + issuer},
		{"issuer gained original operation INSERT",
			"GRANT INSERT ON guard_action_operations TO " + issuer,
			"REVOKE INSERT ON guard_action_operations FROM " + issuer},
		{"issuer gained accepted source bytes UPDATE",
			"GRANT UPDATE (submission_bytes) ON guard_accepted_submission_snapshots TO " + issuer,
			"REVOKE UPDATE (submission_bytes) ON guard_accepted_submission_snapshots FROM " + issuer},
		{"issuer gained accepted source INSERT",
			"GRANT INSERT ON guard_accepted_submission_snapshots TO " + issuer,
			"REVOKE INSERT ON guard_accepted_submission_snapshots FROM " + issuer},
		{"claimer gained original operation INSERT",
			"GRANT INSERT ON guard_action_operations TO " + claimer,
			"REVOKE INSERT ON guard_action_operations FROM " + claimer},
		{"claimer gained accepted source UPDATE",
			"GRANT UPDATE (submission_bytes) ON guard_accepted_submission_snapshots TO " + claimer,
			"REVOKE UPDATE (submission_bytes) ON guard_accepted_submission_snapshots FROM " + claimer},
		{"claimer gained accepted source column SELECT",
			"GRANT SELECT (submission_bytes) ON guard_accepted_submission_snapshots TO " + claimer,
			"REVOKE SELECT (submission_bytes) ON guard_accepted_submission_snapshots FROM " + claimer},
		{"issuer gained external role membership",
			"GRANT " + group + " TO " + issuer,
			"REVOKE " + group + " FROM " + issuer},
		{"external role gained issuer membership",
			"GRANT " + issuer + " TO " + group,
			"REVOKE " + issuer + " FROM " + group},
		{"external role gained claimer membership",
			"GRANT " + claimer + " TO " + group,
			"REVOKE " + claimer + " FROM " + group},
		{"issuer gained outbox column SELECT",
			"GRANT SELECT (event_type) ON guard_outbox_events TO " + issuer,
			"REVOKE SELECT (event_type) ON guard_outbox_events FROM " + issuer},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := db.ExecContext(ctx, tc.grant); err != nil {
				t.Fatal(err)
			}
			if err := VerifyPermitRoleSeparation(ctx, db, schema, issuer, claimer); !errors.Is(err, ErrPermitRoleUnsafe) {
				t.Fatalf("dangerous Permit role grant accepted: %v", err)
			}
			if _, err := db.ExecContext(ctx, tc.revoke); err != nil {
				t.Fatal(err)
			}
			if err := VerifyPermitRoleSeparation(ctx, db, schema, issuer, claimer); err != nil {
				t.Fatalf("restored least privilege still rejected: %v", err)
			}
		})
	}
	// Catalog attestation must predict a successful real COMMIT, not just
	// pass privilege probes. Use the existing test authority only to create
	// an isolated Permit, then claim under the actual restricted role.
	t.Run("restricted_claim_commit", func(t *testing.T) {
		bound, err := NewWithTrustedSchema(db, schema)
		if err != nil {
			t.Fatal(err)
		}
		service, _, resolved := acceptedPermitIssuer(t, bound)
		permit, err := service.Issue(ctx, resolved)
		if err != nil {
			t.Fatal(err)
		}
		db.SetMaxOpenConns(1)
		db.SetMaxIdleConns(1)
		if _, err := db.ExecContext(ctx, "SET ROLE "+claimer); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if _, err := db.ExecContext(context.Background(), "RESET ROLE"); err != nil {
				t.Error(err)
			}
		}()
		var current string
		if err := db.QueryRowContext(ctx, "SELECT current_user").Scan(&current); err != nil || current != claimer {
			t.Fatal("claimer session lost")
		}
		intent, err := bound.ClaimResolvedActionIntent(ctx, permit.PermitID, resolved)
		if err != nil || intent.State != "DISPATCHING" {
			t.Fatalf("restricted claimer could not commit v10/v12/v14/v15 causal journal: %v", err)
		}
		if _, err := bound.ClaimResolvedActionIntent(ctx, permit.PermitID, resolved); !errors.Is(err, ErrPermitAlreadyClaimed) {
			t.Fatalf("duplicate claim: %v", err)
		}
		t.Log("GUARD_RESTRICTED_CLAIM_COMMIT_PASS causal_triggers=enabled claim=once")
	})
	t.Run("original_identity_candidate_acl", func(t *testing.T) {
		for _, stmt := range strings.Split(originalRuntimeIdentityCandidateDDL, "\n-- statement break\n") {
			if strings.TrimSpace(stmt) != "" {
				if _, err := db.ExecContext(ctx, stmt); err != nil {
					t.Fatal(err)
				}
			}
		}
		if err := VerifyPermitRoleSeparation(ctx, db, schema, issuer, claimer); err != nil {
			t.Fatalf("candidate relation without grants changed Permit baseline: %v", err)
		}
		for _, tc := range []struct {
			grant, revoke string
		}{
			{"GRANT SELECT ON guard_original_runtime_identities TO " + issuer, "REVOKE SELECT ON guard_original_runtime_identities FROM " + issuer},
			{"GRANT INSERT (actor_id) ON guard_original_runtime_identities TO " + issuer, "REVOKE INSERT (actor_id) ON guard_original_runtime_identities FROM " + issuer},
			{"GRANT UPDATE (actor_id) ON guard_original_runtime_identities TO " + claimer, "REVOKE UPDATE (actor_id) ON guard_original_runtime_identities FROM " + claimer},
			{"GRANT DELETE, TRUNCATE ON guard_original_runtime_identities TO " + claimer, "REVOKE DELETE, TRUNCATE ON guard_original_runtime_identities FROM " + claimer},
		} {
			if _, err := db.ExecContext(ctx, tc.grant); err != nil {
				t.Fatal(err)
			}
			if err := VerifyPermitRoleSeparation(ctx, db, schema, issuer, claimer); !errors.Is(err, ErrPermitRoleUnsafe) {
				t.Fatalf("Permit identity grant accepted: %s: %v", tc.grant, err)
			}
			if _, err := db.ExecContext(ctx, tc.revoke); err != nil {
				t.Fatal(err)
			}
			if err := VerifyPermitRoleSeparation(ctx, db, schema, issuer, claimer); err != nil {
				t.Fatalf("restored Permit roles rejected: %v", err)
			}
		}
		t.Log("GUARD_ORIGINAL_IDENTITY_PERMIT_ACL_CANDIDATE_PASS issuer=denied claimer=denied restored=true production=false")
	})

}

// TestPermitRoleSeparationDoesNotTrustTemporaryRelationShadow reproduces a
// PostgreSQL pg_temp name-resolution bypass. Unqualified to_regclass('guard_permits')
// resolves a same-named temporary relation before the authoritative table. The
// checker must inspect the relation in current_schema(), not the session shadow.
func TestPermitRoleSeparationDoesNotTrustTemporaryRelationShadow(t *testing.T) {
	_, db := integrationStore(t)
	restrictPublicDatabaseTempForPermitTest(t, db)
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	ctx := context.Background()
	var schema string
	if err := db.QueryRowContext(ctx, "SELECT current_schema()").Scan(&schema); err != nil {
		t.Fatal(err)
	}
	serial := time.Now().UnixNano()
	issuer := fmt.Sprintf("guard_shadow_issuer_%d", serial)
	claimer := fmt.Sprintf("guard_shadow_claimer_%d", serial)
	for _, role := range []string{issuer, claimer} {
		if _, err := db.ExecContext(ctx, "CREATE ROLE "+role+" NOLOGIN"); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_, _ = db.ExecContext(context.Background(), "DROP OWNED BY "+role)
			_, _ = db.ExecContext(context.Background(), "DROP ROLE "+role)
		})
	}
	for _, grant := range []string{
		"GRANT USAGE ON SCHEMA " + schema + " TO " + issuer + ", " + claimer,
		"GRANT SELECT, INSERT ON " + schema + ".guard_permits TO " + issuer,
		"GRANT SELECT ON " + schema + ".guard_action_operations TO " + issuer,
		"GRANT SELECT ON " + schema + ".guard_accepted_submission_snapshots TO " + issuer,
		"GRANT SELECT ON " + schema + ".guard_permits TO " + claimer,
		"GRANT UPDATE (state, claimed_at) ON " + schema + ".guard_permits TO " + claimer,
		"GRANT SELECT, INSERT ON " + schema + ".guard_operation_intents TO " + claimer,
		"GRANT SELECT, INSERT ON " + schema + ".guard_execution_audit TO " + claimer,
		"GRANT UPDATE (state) ON " + schema + ".guard_permits TO " + issuer,
	} {
		if _, err := db.ExecContext(ctx, grant); err != nil {
			t.Fatalf("fixture grant %q: %v", grant, err)
		}
	}

	// Pin the pool to one physical session so VerifyPermitRoleSeparation
	// necessarily reuses the session that owns this temporary shadow table.
	conn, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, err = conn.ExecContext(ctx, `
		CREATE TEMP TABLE guard_permits (
			permit_id uuid, tenant_id text, operation_id uuid, action_hash text,
			binding_digest text, audience text, policy_version text, issued_by text,
			issued_at timestamptz, expires_at timestamptz, revoked_at timestamptz,
			state text, claimed_at timestamptz
		)
	`)
	if err != nil {
		conn.Close()
		t.Fatal(err)
	}
	for _, grant := range []string{
		"GRANT SELECT, INSERT ON pg_temp.guard_permits TO " + issuer,
		"GRANT SELECT ON pg_temp.guard_permits TO " + claimer,
		"GRANT UPDATE (state, claimed_at) ON pg_temp.guard_permits TO " + claimer,
	} {
		if _, err := conn.ExecContext(ctx, grant); err != nil {
			conn.Close()
			t.Fatalf("temporary shadow grant %q: %v", grant, err)
		}
	}
	var shadowed bool
	if err := conn.QueryRowContext(ctx,
		"SELECT to_regclass('guard_permits') = to_regclass('pg_temp.guard_permits')",
	).Scan(&shadowed); err != nil || !shadowed {
		conn.Close()
		t.Fatalf("test did not establish pg_temp relation shadow: shadowed=%t err=%v", shadowed, err)
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}

	// The authoritative table has an unsafe issuer UPDATE grant, while the
	// temp shadow exposes only the expected safe grants. A checker that probes
	// the shadow instead of the authoritative relation will incorrectly pass.
	if err := VerifyPermitRoleSeparation(ctx, db, schema, issuer, claimer); !errors.Is(err, ErrPermitRoleUnsafe) {
		t.Fatalf("unsafe UPDATE on authoritative guard_permits hidden by pg_temp shadow: got %v, want ErrPermitRoleUnsafe", err)
	}
}

// A session can switch current_schema() to a complete, writable decoy and
// still satisfy the role checker if it trusts only schema-relative catalog
// OIDs/grants. A role preflight must be bound to the connection's startup
// search_path before certifying issuer/claimer privilege separation.
func TestPermitRoleSeparationRejectsAlternateSearchPathSchema(t *testing.T) {
	_, db := integrationStore(t)
	restrictPublicDatabaseTempForPermitTest(t, db)
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	ctx := context.Background()
	var trusted string
	if err := db.QueryRowContext(ctx, "SELECT current_schema()").Scan(&trusted); err != nil {
		t.Fatal(err)
	}
	serial := time.Now().UnixNano()
	shadow := fmt.Sprintf("guard_role_decoy_%d", serial)
	issuer := fmt.Sprintf("guard_decoy_issuer_%d", serial)
	claimer := fmt.Sprintf("guard_decoy_claimer_%d", serial)
	for _, role := range []string{issuer, claimer} {
		if _, err := db.ExecContext(ctx, "CREATE ROLE "+role+" NOLOGIN"); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_, _ = db.ExecContext(context.Background(), "DROP OWNED BY "+role)
			_, _ = db.ExecContext(context.Background(), "DROP ROLE "+role)
		})
	}
	if _, err := db.ExecContext(ctx, "CREATE SCHEMA "+shadow); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = db.ExecContext(context.Background(), "SET search_path TO "+trusted)
		_, _ = db.ExecContext(context.Background(), "DROP SCHEMA "+shadow+" CASCADE")
	})

	for _, relation := range []string{
		"guard_action_operations", "guard_accepted_submission_snapshots",
		"guard_outbox_events", "guard_schema_migrations",
		"guard_permits", "guard_operation_intents", "guard_execution_audit",
		"guard_operation_unknown_events", "guard_permit_revocations",
	} {
		var stmt string
		if err := db.QueryRowContext(ctx,
			"SELECT pg_catalog.format('CREATE TABLE %I.%I (LIKE %I.%I INCLUDING ALL)', $1::text,$2::text,$3::text,$2::text)",
			shadow, relation, trusted).Scan(&stmt); err != nil {
			t.Fatal(err)
		}
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			t.Fatalf("create alternate %s: %v", relation, err)
		}
	}
	for _, grant := range []string{
		"GRANT USAGE ON SCHEMA " + shadow + " TO " + issuer + ", " + claimer,
		"GRANT SELECT, INSERT ON " + shadow + ".guard_permits TO " + issuer,
		"GRANT SELECT ON " + shadow + ".guard_action_operations TO " + issuer,
		"GRANT SELECT ON " + shadow + ".guard_accepted_submission_snapshots TO " + issuer,
		"GRANT SELECT ON " + shadow + ".guard_permits TO " + claimer,
		"GRANT UPDATE (state, claimed_at) ON " + shadow + ".guard_permits TO " + claimer,
		"GRANT SELECT, INSERT ON " + shadow + ".guard_operation_intents TO " + claimer,
		"GRANT SELECT, INSERT ON " + shadow + ".guard_execution_audit TO " + claimer,
		// The real authoritative Permit has an unsafe issuer UPDATE grant,
		// and lacks the expected safe grants. The checker must not
		// substitute the decoy's safe-looking role ACL instead.
		"GRANT UPDATE (state) ON " + trusted + ".guard_permits TO " + issuer,
	} {
		if _, err := db.ExecContext(ctx, grant); err != nil {
			t.Fatalf("fixture grant %q: %v", grant, err)
		}
	}
	if _, err := db.ExecContext(ctx, "SET search_path TO "+shadow); err != nil {
		t.Fatal(err)
	}
	var active string
	if err := db.QueryRowContext(ctx, "SELECT current_schema()").Scan(&active); err != nil || active != shadow {
		t.Fatalf("alternate schema not active: %q err=%v", active, err)
	}
	if err := VerifyPermitRoleSeparation(ctx, db, trusted, issuer, claimer); !errors.Is(err, ErrPermitRoleUnsafe) {
		t.Fatalf("role checker accepted safe-looking decoy while real Permit UPDATE grant is unsafe: %v", err)
	}
}
