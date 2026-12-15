package postgres

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/avaargsh/EngageGuard/internal/action"
	"github.com/avaargsh/EngageGuard/internal/approval"
	"github.com/avaargsh/EngageGuard/internal/executorpep"
	"github.com/avaargsh/EngageGuard/internal/issuer"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

// Risk is still a test-only source. Production must independently authenticate
// an actual risk authority and supply its current policy-bound decision.
type lifecycleRiskSource struct {
	evidence issuer.RiskEvidence
}

func (s *lifecycleRiskSource) ReadCurrentRisk(_ context.Context, _ issuer.ReviewBinding, _ string) (issuer.RiskEvidence, error) {
	return s.evidence, nil
}

// The independent live authorities remain fixtures. The second read hook
// commits a real approval revocation between the two gate observations.
type approvalGateTestAuthority struct {
	calls      int
	onSecond   func() error
	credential executorpep.ExecutorCredential
	current    issuer.Authorization
}

func (a *approvalGateTestAuthority) VerifyResolvedCurrent(_ context.Context, peer executorpep.ExecutorCredential, _, _ string, _ action.ActionRequest) (issuer.Authorization, error) {
	a.calls++
	if peer != a.credential {
		return issuer.Authorization{}, executorpep.ErrLiveDenied
	}
	if a.calls == 2 && a.onSecond != nil {
		if err := a.onSecond(); err != nil {
			return issuer.Authorization{}, err
		}
	}
	return a.current, nil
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
			risk := &lifecycleRiskSource{evidence: issuer.RiskEvidence{
				Binding: issuer.ReviewBinding{
					TenantID: resolved.TenantID, OperationID: resolved.OperationID,
					ActionHash: fixture.result.ActionHash, PolicyVersion: resolved.PolicyVersion,
				},
				DecisionID: "risk-decision-fixture", Revision: fixture.result.RiskRevision,
				PolicyDigest: strings.Repeat("a", 64), EvidenceDigest: strings.Repeat("b", 64),
				RevocationEpoch: 1, Status: issuer.RiskAllowed, IssuedAt: time.Now().UTC().Add(-time.Minute),
				ValidUntil: fixture.result.ValidUntil,
			}}
			authority, err := issuer.NewReviewBoundAuthority(fixture, reader, risk, time.Now)
			if err != nil {
				t.Fatal(err)
			}
			service, err := issuer.New(issuer.Config{
				IssuerIdentity: "spiffe://platform.example/ns/guard/sa/issuer",
				MaxTTL:         5 * time.Minute,
				Now:            time.Now,
			}, authority, ledger)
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
			t.Run("risk_denied_before_issue", func(t *testing.T) {
				risk.evidence.Status = "DENY"
				defer func() { risk.evidence.Status = issuer.RiskAllowed }()
				p, err := service.Issue(ctx, resolved)
				if !errors.Is(err, issuer.ErrDenied) || p != (issuer.ScopedPermit{}) {
					t.Fatalf("denied risk issued Permit: %+v %v", p, err)
				}
			})
			if t.Failed() {
				return
			}
			assertCounts(0, 0, 0, 2)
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
			current, err := authority.VerifyIssue(ctx, resolved)
			if err != nil {
				t.Fatal(err)
			}
			live := &approvalGateTestAuthority{current: current, credential: executorpep.ExecutorCredential{
				SPIFFEID:        "spiffe://platform.example/ns/sandbox/sa/executor",
				LeafSHA256:      sha256.Sum256(identity.Certificate[0]),
				TrustRootSHA256: sha256.Sum256(root.Raw),
			}}
			gate, err := executorpep.NewResolvedGate(executorpep.ResolvedBinding{
				Binding: executorpep.Binding{
					ExecutorSPIFFEID: "spiffe://platform.example/ns/sandbox/sa/executor",
					TenantID:         resolved.TenantID, Audience: resolved.Audience, ClientRoot: root,
				},
				ToolBindingDigest: resolved.ToolBindingDigest,
			}, strict, live, activeCredentialFixture{})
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
				for _, tc := range []struct {
					name   string
					mutate func(*issuer.Authorization)
				}{
					{"live_attempt_drift", func(a *issuer.Authorization) { a.RuntimeAttemptID = "different-runtime-attempt" }},
					{"live_turn_drift", func(a *issuer.Authorization) { a.TurnID = "different-turn" }},
					{"live_approval_drift", func(a *issuer.Authorization) { a.ApprovalRef = "different-approval" }},
					{"live_risk_drift", func(a *issuer.Authorization) { a.RiskRevision = "different-risk" }},
				} {
					t.Run(tc.name, func(t *testing.T) {
						live.calls = 0
						live.current = current
						defer func() { live.current = current }()
						tc.mutate(&live.current)
						// Each observation is locally valid for the action. Only
						// the exact immutable issue evidence can reject this drift.
						if !live.current.MatchesResolvedAction(resolved, time.Now()) {
							t.Fatal("drift fixture is not an otherwise valid current observation")
						}
						if err := checkNetwork(t); !errors.Is(err, executorpep.ErrBlocked) || !errors.Is(err, ErrPreEffectBlocked) || live.calls != 1 {
							t.Fatalf("current authority drift reached preflight: %v reads=%d", err, live.calls)
						}
						assertCounts(1, 1, 1, 2)
					})
				}
				t.Run("live_risk_changes_between_reads", func(t *testing.T) {
					live.calls = 0
					live.onSecond = func() error {
						live.current.RiskRevision = "different-risk"
						return nil
					}
					defer func() {
						live.onSecond = nil
						live.current = current
					}()
					if err := checkNetwork(t); !errors.Is(err, executorpep.ErrBlocked) || !errors.Is(err, executorpep.ErrLiveDenied) || live.calls != 2 {
						t.Fatalf("changing authority accepted: %v reads=%d", err, live.calls)
					}
					assertCounts(1, 1, 1, 2)
				})
				t.Run("live_same_authority_restored", func(t *testing.T) {
					live.calls = 0
					if err := checkNetwork(t); err != nil || live.calls != 2 {
						t.Fatalf("original live authority: %v reads=%d", err, live.calls)
					}
					assertCounts(1, 1, 1, 2)
				})
				if t.Failed() {
					return
				}
				t.Log("GUARD_RESOLVED_CURRENT_ISSUANCE_FENCE_PASS postgres=real mtls=real attempt=bound turn=bound approval=bound risk=bound drift=denied restored=true authority=fixture effect=absent production=false")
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

// The hook runs only after the actual Permit ledger reports a durable commit.
type permitCommitHook struct {
	issuer.PermitLedger
	afterCommit func() error
}

func (l permitCommitHook) PersistIssuedPermit(ctx context.Context, draft issuer.PermitDraft, ttl time.Duration) (issuer.PersistedPermit, error) {
	persisted, err := l.PermitLedger.PersistIssuedPermit(ctx, draft, ttl)
	if err != nil {
		return issuer.PersistedPermit{}, err
	}
	if err := l.afterCommit(); err != nil {
		return issuer.PersistedPermit{}, err
	}
	return persisted, nil
}

func TestApprovalRevokedAfterPermitCommit(t *testing.T) {
	store, db := integrationStore(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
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
	binding := approval.Binding{
		TenantID: resolved.TenantID, OperationID: resolved.OperationID,
		ActionHash: fixture.result.ActionHash, PolicyVersion: resolved.PolicyVersion,
	}
	id := fixture.result.ApprovalRef
	pending, err := writer.Create(ctx, binding, id, "requester", time.Now().UTC().Add(time.Minute).Truncate(time.Microsecond))
	if err != nil {
		t.Fatal(err)
	}
	approved, err := writer.Ledger().Decide(ctx, approval.Decision{
		ID: "approve-1", ApprovalID: id, Binding: binding,
		Reviewer: "reviewer", Outcome: approval.Approved,
	}, pending.Revision)
	if err != nil {
		t.Fatal(err)
	}
	risk := &lifecycleRiskSource{evidence: issuer.RiskEvidence{
		Binding: issuer.ReviewBinding(binding), DecisionID: "risk-decision-fixture",
		Revision: fixture.result.RiskRevision, PolicyDigest: strings.Repeat("a", 64),
		EvidenceDigest: strings.Repeat("b", 64), RevocationEpoch: 1,
		Status: issuer.RiskAllowed, IssuedAt: time.Now().UTC().Add(-time.Minute),
		ValidUntil: fixture.result.ValidUntil,
	}}
	authority, err := issuer.NewReviewBoundAuthority(fixture, reader, risk, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	ledger, err := NewPermitIssuerLedger(store)
	if err != nil {
		t.Fatal(err)
	}
	hookCalls := 0
	hook := permitCommitHook{PermitLedger: ledger, afterCommit: func() error {
		hookCalls++
		_, err := writer.Ledger().Revoke(ctx, approval.Revocation{
			ID: "revoke-1", ApprovalID: id, Binding: binding, Actor: "security-reviewer",
		}, approved.Revision)
		return err
	}}
	service, err := issuer.New(issuer.Config{
		IssuerIdentity: "spiffe://platform.example/ns/guard/sa/issuer",
		MaxTTL:         5 * time.Minute,
		Now:            time.Now,
	}, authority, hook)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if p, err := service.Issue(ctx, resolved); !errors.Is(err, issuer.ErrDenied) || p != (issuer.ScopedPermit{}) {
			t.Fatalf("revoked approval returned Permit: %+v %v", p, err)
		}
	}
	var permits, evidence, intents, events int
	if err := db.QueryRowContext(ctx, `SELECT
		(SELECT count(*) FROM guard_permits),
		(SELECT count(*) FROM guard_permit_authority_evidence),
		(SELECT count(*) FROM guard_operation_intents),
		(SELECT count(*) FROM guard_approval_events)`).Scan(&permits, &evidence, &intents, &events); err != nil {
		t.Fatal(err)
	}
	if hookCalls != 1 || permits != 1 || evidence != 1 || intents != 0 || events != 3 {
		t.Fatalf("unexpected durable history: commits=%d permits=%d evidence=%d intents=%d events=%d", hookCalls, permits, evidence, intents, events)
	}
}

// activeCredentialFixture is test-only; it is not an independent registry.
type activeCredentialFixture struct{}

func (activeCredentialFixture) ReadCurrentCredential(_ context.Context, scope executorpep.CredentialScope) (executorpep.CredentialObservation, error) {
	return executorpep.CredentialObservation{Scope: scope, Revision: 1, ValidUntil: time.Now().Add(25 * time.Second)}, nil
}
