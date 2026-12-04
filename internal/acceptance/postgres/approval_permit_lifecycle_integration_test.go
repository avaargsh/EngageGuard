package postgres

import (
	"context"
	"crypto/tls"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/avaargsh/EngageGuard/internal/action"
	"github.com/avaargsh/EngageGuard/internal/approval"
	"github.com/avaargsh/EngageGuard/internal/executorpep"
	"github.com/avaargsh/EngageGuard/internal/issuer"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

// Test-only composition: non-approval authorities are deliberately fixtures.
// No production issuer, role, provider or dispatch route is registered here.
type approvalBoundTestAuthority struct {
	source    issuer.Authority
	approvals *approval.Postgres
}

func (a approvalBoundTestAuthority) VerifyIssue(ctx context.Context, resolved action.ActionRequest) (issuer.Authorization, error) {
	auth, err := a.source.VerifyIssue(ctx, resolved)
	if err != nil {
		return issuer.Authorization{}, err
	}
	hash, err := action.ActionHash(resolved)
	if err != nil {
		return issuer.Authorization{}, issuer.ErrDenied
	}
	binding := approval.Binding{
		TenantID: resolved.TenantID, OperationID: resolved.OperationID,
		ActionHash: hash, PolicyVersion: resolved.PolicyVersion,
	}
	record, err := a.approvals.GetEffectiveApproved(ctx, binding, auth.ApprovalRef)
	if errors.Is(err, approval.ErrInactive) || errors.Is(err, approval.ErrNotFound) || errors.Is(err, approval.ErrInvalid) {
		return issuer.Authorization{}, issuer.ErrDenied
	}
	if err != nil {
		return issuer.Authorization{}, issuer.ErrUnavailable
	}
	// The Permit lifetime cannot exceed the approval's immutable expiry.
	if record.ExpiresAt.Before(auth.ValidUntil) {
		auth.ValidUntil = record.ExpiresAt
	}
	return auth, nil
}

// The independent live authorities remain fixtures. The second read hook
// commits a real approval revocation between the two gate observations.
type approvalGateTestAuthority struct {
	calls    int
	onSecond func() error
}

func (a *approvalGateTestAuthority) VerifyResolvedCurrent(_ context.Context, _, _, _ string, _ action.ActionRequest) error {
	a.calls++
	if a.calls == 2 && a.onSecond != nil {
		return a.onSecond()
	}
	return nil
}

func TestApprovalBoundPermitLifecycle(t *testing.T) {
	for _, phase := range []string{"revoked", "expired"} {
		t.Run(phase, func(t *testing.T) {
			store, db := integrationStore(t)
			ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
			defer cancel()

			_, fixture, resolved := acceptedPermitIssuer(t, store)
			writer, err := approval.NewPostgres(db, store.trustedSchema)
			if err != nil {
				t.Fatal(err)
			}
			cfg, err := pgx.ParseConfig(os.Getenv("GUARD_PG_DSN"))
			if err != nil {
				t.Fatal(err)
			}
			readerDB := stdlib.OpenDB(*cfg)
			defer readerDB.Close()
			reader, err := approval.NewPostgres(readerDB, store.trustedSchema)
			if err != nil {
				t.Fatal(err)
			}
			ledger, err := NewPermitIssuerLedger(store)
			if err != nil {
				t.Fatal(err)
			}
			service, err := issuer.New(issuer.Config{
				IssuerIdentity: "spiffe://platform.example/ns/guard/sa/issuer",
				MaxTTL:         5 * time.Minute,
				Now:            time.Now,
			}, approvalBoundTestAuthority{source: fixture, approvals: reader}, ledger)
			if err != nil {
				t.Fatal(err)
			}
			binding := approval.Binding{
				TenantID: resolved.TenantID, OperationID: resolved.OperationID,
				ActionHash: fixture.result.ActionHash, PolicyVersion: resolved.PolicyVersion,
			}
			id := fixture.result.ApprovalRef
			assertDenied := func() {
				t.Helper()
				p, err := service.Issue(ctx, resolved)
				if !errors.Is(err, issuer.ErrDenied) || p != (issuer.ScopedPermit{}) {
					t.Fatalf("inactive approval issued or replayed Permit: %+v %v", p, err)
				}
			}
			assertCounts := func(permits, evidence, intents, events int) {
				t.Helper()
				var p, e, i, a int
				if err := db.QueryRowContext(ctx, `SELECT
					(SELECT count(*) FROM guard_permits),
					(SELECT count(*) FROM guard_permit_authority_evidence),
					(SELECT count(*) FROM guard_operation_intents),
					(SELECT count(*) FROM guard_approval_events)`).Scan(&p, &e, &i, &a); err != nil {
					t.Fatal(err)
				}
				if p != permits || e != evidence || i != intents || a != events {
					t.Fatalf("ledger counts permits/evidence/intents/approval events=%d/%d/%d/%d, want %d/%d/%d/%d", p, e, i, a, permits, evidence, intents, events)
				}
			}

			assertDenied()
			assertCounts(0, 0, 0, 0)
			var now time.Time
			if err := db.QueryRowContext(ctx, "SELECT pg_catalog.clock_timestamp()").Scan(&now); err != nil {
				t.Fatal(err)
			}
			ttl := time.Minute
			if phase == "expired" {
				ttl = 10 * time.Second
			}
			expires := now.UTC().Add(ttl).Truncate(time.Microsecond)
			pending, err := writer.Create(ctx, binding, id, "requester", expires)
			if err != nil {
				t.Fatal(err)
			}
			assertDenied()
			assertCounts(0, 0, 0, 1)

			decision := approval.Decision{
				ID: "approve-1", ApprovalID: id, Binding: binding,
				Reviewer: "reviewer", Outcome: approval.Approved,
			}
			approved, err := writer.Ledger().Decide(ctx, decision, pending.Revision)
			if err != nil {
				t.Fatal(err)
			}
			permit, err := service.Issue(ctx, resolved)
			if err != nil {
				t.Fatal(err)
			}
			if v := permit.Draft.Values(); v.ApprovalRef != approved.ID || v.ActionHash != binding.ActionHash || !v.ExpiresAt.Equal(approved.ExpiresAt) {
				t.Fatalf("Permit lost effective approval binding/expiry: %+v", v)
			}
			replay, err := service.Issue(ctx, resolved)
			if err != nil || replay != permit {
				t.Fatalf("valid issue replay changed Permit: %+v %v", replay, err)
			}
			intent, err := store.ClaimResolvedActionIntent(ctx, permit.PermitID, resolved)
			if err != nil {
				t.Fatal(err)
			}
			if err := store.InspectResolvedPreEffectLedger(ctx, permit.PermitID, intent.AttemptID, resolved); err != nil {
				t.Fatal(err)
			}
			strict, err := NewApprovalBoundPreEffectLedger(store)
			if err != nil {
				t.Fatal(err)
			}
			if err := strict.InspectResolvedPreEffectLedger(ctx, permit.PermitID, intent.AttemptID, resolved); err != nil {
				t.Fatalf("active approval-bound preflight: %v", err)
			}
			assertCounts(1, 1, 1, 2)
			root, identity := signedExecutorTestIdentity(t)
			live := &approvalGateTestAuthority{}
			gate, err := executorpep.NewResolvedGate(executorpep.Binding{
				ExecutorSPIFFEID: "spiffe://platform.example/ns/sandbox/sa/executor",
				TenantID:         resolved.TenantID, Audience: resolved.Audience, ClientRoot: root,
			}, strict, live)
			if err != nil {
				t.Fatal(err)
			}
			checkNetwork := func(t *testing.T) error {
				t.Helper()
				return executorNetworkGateCheck(t, ctx, root, identity, func(peer *tls.ConnectionState) error {
					return gate.Check(ctx, peer, permit.PermitID, intent.AttemptID, resolved)
				})
			}
			if err := checkNetwork(t); err != nil || live.calls != 2 {
				t.Fatalf("active approval gate: %v, live observations=%d", err, live.calls)
			}

			if phase == "revoked" {
				t.Run("mtls_gate_revocation_between_reads", func(t *testing.T) {
					live.calls = 0
					live.onSecond = func() error {
						_, err := writer.Ledger().Revoke(ctx, approval.Revocation{
							ID: "revoke-1", ApprovalID: id, Binding: binding, Actor: "security-reviewer",
						}, approved.Revision)
						return err
					}
					if err := checkNetwork(t); !errors.Is(err, executorpep.ErrBlocked) || !errors.Is(err, ErrPreEffectBlocked) || live.calls != 2 {
						t.Fatalf("revoked between live/ledger pairs: %v, live observations=%d", err, live.calls)
					}
					live.onSecond = nil
					var revoked bool
					if err := db.QueryRowContext(ctx, "SELECT revoked_at IS NOT NULL FROM guard_permits WHERE permit_id=$1::uuid", permit.PermitID).Scan(&revoked); err != nil || revoked {
						t.Fatalf("gate mutated Permit: %t %v", revoked, err)
					}
				})
				if t.Failed() {
					return
				}
				assertCounts(1, 1, 1, 3)
				assertDenied()
				// A committed approval revocation must block the strict reader
				// even before any separate Permit revocation is recorded.
				if err := strict.InspectResolvedPreEffectLedger(ctx, permit.PermitID, intent.AttemptID, resolved); !errors.Is(err, ErrPreEffectBlocked) {
					t.Fatalf("approval revocation failed to fence preflight: %v", err)
				}
				var revoked bool
				if err := db.QueryRowContext(ctx, "SELECT revoked_at IS NOT NULL FROM guard_permits WHERE permit_id=$1::uuid", permit.PermitID).Scan(&revoked); err != nil || revoked {
					t.Fatalf("strict read unexpectedly changed Permit revocation: %t %v", revoked, err)
				}
				// Approval revocation and Permit revocation are distinct.
				// Exercise the existing internal Permit revocation primitive,
				// not an invented automatic distributed revocation mechanism.
				if changed, err := store.RevokeScopedPermit(ctx, resolved.TenantID, permit.PermitID, "revoke-1", "HUMAN_REVOKED"); err != nil || !changed {
					t.Fatalf("Permit revoke: %t %v", changed, err)
				}
				assertCounts(1, 1, 1, 3)
			} else {
				// Wait using the actual DB clock; no mutated timestamps, fake
				// wall clock, disabled triggers or fabricated expired records.
				if _, err := db.ExecContext(ctx, "SELECT pg_catalog.pg_sleep_until($1::timestamptz)", expires); err != nil {
					t.Fatal(err)
				}
				assertDenied()
				assertCounts(1, 1, 1, 2)
			}
			if err := strict.InspectResolvedPreEffectLedger(ctx, permit.PermitID, intent.AttemptID, resolved); !errors.Is(err, ErrPreEffectBlocked) {
				t.Fatalf("inactive approval-bound preflight: %v", err)
			}
			live.calls = 0
			if err := checkNetwork(t); !errors.Is(err, executorpep.ErrBlocked) || live.calls != 1 {
				t.Fatalf("inactive approval passed first gate observation: %v, live observations=%d", err, live.calls)
			}
			if got, err := reader.GetEffectiveApproved(ctx, binding, id); !errors.Is(err, approval.ErrInactive) || got != (approval.Record{}) {
				t.Fatalf("inactive approval remained effective: %+v %v", got, err)
			}
			if err := store.InspectResolvedPreEffectLedger(ctx, permit.PermitID, intent.AttemptID, resolved); !errors.Is(err, ErrPreEffectBlocked) {
				t.Fatalf("inactive Permit passed pre-effect ledger: %v", err)
			}
			historical, err := reader.Get(ctx, binding, id)
			if err != nil || historical.Status != approval.Approved || historical.DecisionID != approved.DecisionID {
				t.Fatalf("historical approval was lost or rewritten: %+v %v", historical, err)
			}
		})
	}
}

func TestApprovalBoundPreEffectRejectsMissingApproval(t *testing.T) {
	store, _ := integrationStore(t)
	ctx := context.Background()
	service, _, resolved := acceptedPermitIssuer(t, store)
	permit, err := service.Issue(ctx, resolved)
	if err != nil {
		t.Fatal(err)
	}
	intent, err := store.ClaimResolvedActionIntent(ctx, permit.PermitID, resolved)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.InspectResolvedPreEffectLedger(ctx, permit.PermitID, intent.AttemptID, resolved); err != nil {
		t.Fatal(err)
	}
	strict, err := NewApprovalBoundPreEffectLedger(store)
	if err != nil {
		t.Fatal(err)
	}
	if err := strict.InspectResolvedPreEffectLedger(ctx, permit.PermitID, intent.AttemptID, resolved); !errors.Is(err, ErrPreEffectBlocked) {
		t.Fatalf("missing approval accepted by strict preflight: %v", err)
	}
}
