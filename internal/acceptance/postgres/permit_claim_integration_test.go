package postgres

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/avaargsh/EngageGuard/internal/action"
)

// This fixture stands in ONLY for future trusted PEP/approval issuance.
// There is no public API to issue an action Permit in this slice.
func seededWorkspacePermit(t *testing.T) (*Store, action.WorkspaceWrite, string) {
	return seededWorkspacePermitWithExpiry(t, time.Now().UTC().Add(time.Hour))
}

func seededWorkspacePermitWithExpiry(t *testing.T, expiresAt time.Time) (*Store, action.WorkspaceWrite, string) {
	t.Helper()
	return seededWorkspacePermitWithExpiryFunc(t, func(_ *sql.DB) time.Time { return expiresAt })
}

// Relative expiry starts after schema migration and acceptance, using the
// same database clock that enforces the Permit claim deadline.
func seededWorkspacePermitWithTTL(t *testing.T, ttl time.Duration) (*Store, action.WorkspaceWrite, string) {
	t.Helper()
	return seededWorkspacePermitWithExpiryFunc(t, func(db *sql.DB) time.Time {
		var now time.Time
		if err := db.QueryRow("SELECT clock_timestamp()").Scan(&now); err != nil {
			t.Fatal(err)
		}
		return now.Add(ttl)
	})
}

func seededWorkspacePermitWithExpiryFunc(t *testing.T, expiry func(*sql.DB) time.Time) (*Store, action.WorkspaceWrite, string) {
	t.Helper()
	store, db := integrationStore(t)
	op, created, err := store.Accept(context.Background(), "tenant-a", "key-1", sampleSubmission())
	if err != nil || !created {
		t.Fatalf("accept: %v, created=%v", err, created)
	}
	resolved := action.WorkspaceWrite{
		SchemaVersion:     "v0.1",
		TenantID:          "tenant-a",
		SubjectID:         "verified-runtime-subject",
		AgentID:           "verified-agent",
		OperationID:       op.OperationID,
		CapabilityID:      "workspace.write",
		ToolBindingDigest: strings.Repeat("a", 64),
		PolicyVersion:     "signed-policy-7",
		Audience:          "trusted-workspace-executor",
		WorkspaceID:       "workspace-1",
		RelativePath:      "docs/output.md",
		ContentDigest:     strings.Repeat("b", 64),
	}
	hash, err := action.Hash(resolved)
	if err != nil {
		t.Fatal(err)
	}
	expiresAt := expiry(db).UTC().Truncate(time.Microsecond)
	issuedAt := time.Now().UTC().Add(-time.Minute).Truncate(time.Microsecond)
	if !expiresAt.After(issuedAt) {
		issuedAt = expiresAt.Add(-time.Hour).Truncate(time.Microsecond)
	}
	const issuedBy = "test-only-trusted-issuer"
	var permitID string
	err = db.QueryRow(`INSERT INTO guard_permits
			(tenant_id, operation_id, action_hash, binding_digest, audience,
			 policy_version, issued_by, issued_at, expires_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
			RETURNING permit_id::text`,
		resolved.TenantID, resolved.OperationID, hash,
		resolved.ToolBindingDigest, resolved.Audience, resolved.PolicyVersion,
		issuedBy, issuedAt, expiresAt,
	).Scan(&permitID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`
		INSERT INTO guard_permit_authority_evidence
			(tenant_id,operation_id,permit_id,run_id,runtime_attempt_id,turn_id,
			 approval_ref,risk_revision,action_hash,binding_digest,audience,
			 policy_version,issued_by,issued_at,expires_at)
		VALUES ($1,$2::uuid,$3::uuid,'run-1','run-attempt-1','turn-1',
		        'approval-1','risk-17',$4,$5,$6,$7,$8,$9,$10)
	`, resolved.TenantID, resolved.OperationID, permitID, hash,
		resolved.ToolBindingDigest, resolved.Audience, resolved.PolicyVersion,
		issuedBy, issuedAt, expiresAt); err != nil {
		t.Fatal(err)
	}
	return store, resolved, permitID
}

// Malformed external Permit selectors must be denied using a stable,
// fail-closed domain error, before PostgreSQL attempts a UUID cast.
// No attempt or audit may be created for a rejected selector.
func TestClaimRejectsMalformedPermitIDBeforeDatabaseCast(t *testing.T) {
	store, resolved, permitID := seededWorkspacePermit(t)
	for _, bad := range []string{
		"not-a-uuid",
		"6A9FF43E-366E-451B-8C7F-37F5870B0EF3",
		"6a9ff43e-366e-451b-8c7f-37f5870b0ef3' OR TRUE",
	} {
		t.Run(bad, func(t *testing.T) {
			if _, err := store.ClaimAuthorizedIntent(context.Background(), bad, resolved); !errors.Is(err, ErrPermitMismatch) {
				t.Fatalf("malformed Permit ID error=%v, want ErrPermitMismatch before SQL UUID cast", err)
			}
		})
	}
	var state string
	if err := store.db.QueryRow("SELECT state FROM guard_permits WHERE permit_id=$1::uuid", permitID).Scan(&state); err != nil {
		t.Fatal(err)
	}
	if state != "ISSUED" {
		t.Fatalf("malformed Permit ID changed issued Permit state: %s", state)
	}
	var count int
	if err := store.db.QueryRow("SELECT count(*) FROM guard_operation_intents").Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("malformed Permit ID created %d dispatch attempts", count)
	}
}

// A resolved OperationID is part of the trusted action identity. Reject
// malformed/noncanonical UUIDs before PostgreSQL's ::uuid coercion can
// return driver-specific 22P02 or normalize an alternate representation.
func TestClaimRejectsMalformedOperationIDBeforeDatabaseCast(t *testing.T) {
	store, resolved, permitID := seededWorkspacePermit(t)
	for _, bad := range []string{
		"not-a-uuid",
		strings.ToUpper(resolved.OperationID),
		resolved.OperationID + "' OR TRUE",
	} {
		t.Run(bad, func(t *testing.T) {
			untrusted := resolved
			untrusted.OperationID = bad
			if _, err := store.ClaimAuthorizedIntent(context.Background(), permitID, untrusted); !errors.Is(err, ErrPermitMismatch) {
				t.Fatalf("malformed OperationID error=%v, want ErrPermitMismatch before SQL UUID cast", err)
			}
		})
	}
	var state string
	if err := store.db.QueryRow("SELECT state FROM guard_permits WHERE permit_id=$1::uuid", permitID).Scan(&state); err != nil {
		t.Fatal(err)
	}
	if state != "ISSUED" {
		t.Fatalf("malformed OperationID changed Permit state: %s", state)
	}
	var intents int
	if err := store.db.QueryRow("SELECT count(*) FROM guard_operation_intents").Scan(&intents); err != nil {
		t.Fatal(err)
	}
	if intents != 0 {
		t.Fatalf("malformed OperationID created %d intents", intents)
	}
}

func TestClaimPermitAndIntentAreAtomicAndOneTimeUnderConcurrency(t *testing.T) {
	store, resolved, permitID := seededWorkspacePermit(t)
	const clients = 16
	type result struct {
		intent DispatchIntent
		err    error
	}
	results := make(chan result, clients)
	var wg sync.WaitGroup
	for range clients {
		wg.Add(1)
		go func() {
			defer wg.Done()
			intent, err := store.ClaimAuthorizedIntent(context.Background(), permitID, resolved)
			results <- result{intent, err}
		}()
	}
	wg.Wait()
	close(results)
	successes, alreadyClaimed := 0, 0
	for got := range results {
		switch {
		case got.err == nil:
			successes++
			if got.intent.PermitID != permitID || got.intent.OperationID != resolved.OperationID ||
				got.intent.AttemptID == "" || got.intent.State != "DISPATCHING" {
				t.Fatalf("unbound intent: %+v", got.intent)
			}
		case errors.Is(got.err, ErrPermitAlreadyClaimed):
			alreadyClaimed++
		default:
			t.Fatalf("unexpected claim error: %v", got.err)
		}
	}
	if successes != 1 || alreadyClaimed != clients-1 {
		t.Fatalf("claimed=%d already-claimed=%d; want 1 and %d", successes, alreadyClaimed, clients-1)
	}
	reconstructed := newPinnedStoreCopy(t, store)
	if _, err := reconstructed.ClaimAuthorizedIntent(context.Background(), permitID, resolved); !errors.Is(err, ErrPermitAlreadyClaimed) {
		t.Fatalf("reconstructed pinned store replay = %v, want explicit already-claimed fence", err)
	}
	var claimed, intents, audits int
	err := store.db.QueryRow(`SELECT count(*) FROM guard_permits
		WHERE permit_id=$1::uuid AND state='CLAIMED'`, permitID).Scan(&claimed)
	if err != nil {
		t.Fatal(err)
	}
	err = store.db.QueryRow(`SELECT count(*) FROM guard_operation_intents WHERE permit_id=$1::uuid`, permitID).Scan(&intents)
	if err != nil {
		t.Fatal(err)
	}
	err = store.db.QueryRow(`SELECT count(*) FROM guard_execution_audit WHERE permit_id=$1::uuid AND event_type='guard.operation.dispatching.v1'`, permitID).Scan(&audits)
	if err != nil {
		t.Fatal(err)
	}
	if claimed != 1 || intents != 1 || audits != 1 {
		t.Fatalf("atomic claim/intents/audit = %d/%d/%d; want 1/1/1", claimed, intents, audits)
	}
}

func TestClaimRejectsActionDriftAndWrongTenantBeforeAnyWrite(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*action.WorkspaceWrite)
	}{
		{"modified content", func(a *action.WorkspaceWrite) { a.ContentDigest = strings.Repeat("c", 64) }},
		{"modified binding", func(a *action.WorkspaceWrite) { a.ToolBindingDigest = strings.Repeat("c", 64) }},
		{"modified target path", func(a *action.WorkspaceWrite) { a.RelativePath = "docs/other.md" }},
		{"wrong audience", func(a *action.WorkspaceWrite) { a.Audience = "unknown-executor" }},
		{"cross tenant", func(a *action.WorkspaceWrite) { a.TenantID = "tenant-b" }},
		{"wrong operation", func(a *action.WorkspaceWrite) { a.OperationID = "6a9ff43e-366e-451b-8c7f-37f5870b0ef3" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, resolved, permitID := seededWorkspacePermit(t)
			tc.change(&resolved)
			if _, err := store.ClaimAuthorizedIntent(context.Background(), permitID, resolved); err == nil {
				t.Fatal("changed action was able to claim original permit")
			}
			var state string
			if err := store.db.QueryRow("SELECT state FROM guard_permits WHERE permit_id=$1::uuid", permitID).Scan(&state); err != nil {
				t.Fatal(err)
			}
			if state != "ISSUED" {
				t.Fatalf("incorrectly claimed permit: %s", state)
			}
			var count int
			if err := store.db.QueryRow("SELECT count(*) FROM guard_operation_intents").Scan(&count); err != nil {
				t.Fatal(err)
			}
			if count != 0 {
				t.Fatalf("invalid claim created %d intents", count)
			}
		})
	}
}

func TestClaimRejectsExpiredOrRevokedPermit(t *testing.T) {
	for _, name := range []string{"expired", "revoked"} {
		t.Run(name, func(t *testing.T) {
			expiry := time.Now().UTC().Add(time.Hour)
			if name == "expired" {
				// Expiry is fixed at issuance, never mutated to fabricate a
				// completed Permit; the v8 database trigger forbids that drift.
				expiry = time.Now().UTC().Add(-time.Minute)
			}
			store, resolved, permitID := seededWorkspacePermitWithExpiry(t, expiry)
			if name == "revoked" {
				if revoked, err := store.RevokeScopedPermit(context.Background(), resolved.TenantID, permitID,
					"permit-expiration-test", "POLICY_REVOKED"); err != nil || !revoked {
					t.Fatalf("seed authentic revoked state: %t %v", revoked, err)
				}
			}
			if _, err := store.ClaimAuthorizedIntent(context.Background(), permitID, resolved); !errors.Is(err, ErrPermitUnavailable) {
				t.Fatalf("expired or revoked permit claim error=%v, want ErrPermitUnavailable", err)
			}
		})
	}
}

func TestClaimAuditFailureRollsBackPermitAndIntent(t *testing.T) {
	store, resolved, permitID := seededWorkspacePermit(t)
	_, err := store.db.Exec(`CREATE FUNCTION reject_dispatch_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'injected audit failure'; END; $$`)
	if err != nil {
		t.Fatal(err)
	}
	_, err = store.db.Exec(`CREATE TRIGGER reject_dispatch_audit BEFORE INSERT ON guard_execution_audit FOR EACH ROW EXECUTE FUNCTION reject_dispatch_audit()`)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.ClaimAuthorizedIntent(context.Background(), permitID, resolved); err == nil {
		t.Fatal("claim committed despite audit failure")
	}
	var state string
	if err := store.db.QueryRow("SELECT state FROM guard_permits WHERE permit_id=$1::uuid", permitID).Scan(&state); err != nil {
		t.Fatal(err)
	}
	if state != "ISSUED" {
		t.Fatalf("partially committed claim: %s", state)
	}
	for _, table := range []string{"guard_operation_intents", "guard_execution_audit"} {
		var count int
		if err := store.db.QueryRow("SELECT count(*) FROM " + table).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count != 0 {
			t.Fatalf("partial write left %d rows in %s", count, table)
		}
	}
}
