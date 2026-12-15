package admission

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/avaargsh/EngageGuard/internal/acceptance/postgres"
	"github.com/avaargsh/EngageGuard/internal/action"
	"github.com/avaargsh/EngageGuard/internal/approval"
	"github.com/avaargsh/EngageGuard/internal/executorpep"
	"github.com/avaargsh/EngageGuard/internal/issuer"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

// The real read-only Runtime service must supply the current Attempt/Turn on
// every issuance or pre-effect observation, even for an already claimed
// Permit. Other authority fields in this test are explicitly fixtures.
type liveRuntimePermitAuthority struct {
	runtime *RuntimeGuardExecutionAuthorityClient
	binding RuntimeExecutionAuthoritySnapshot
	value   issuer.Authorization
}

func (a liveRuntimePermitAuthority) VerifyIssue(ctx context.Context, resolved action.ActionRequest) (issuer.Authorization, error) {
	hash, err := action.ActionHash(resolved)
	if err != nil || hash != a.value.ActionHash {
		return issuer.Authorization{}, issuer.ErrDenied
	}
	got, err := a.runtime.GetGuardExecutionAuthority(ctx, resolved.TenantID, resolved.RunID, a.binding.TurnID)
	if errors.Is(err, ErrForbidden) {
		return issuer.Authorization{}, issuer.ErrDenied
	}
	if err != nil {
		return issuer.Authorization{}, issuer.ErrUnavailable
	}
	if got != a.binding || got.AgentID != resolved.AgentID {
		return issuer.Authorization{}, issuer.ErrDenied
	}
	value := a.value
	value.RuntimeAttemptID, value.TurnID = got.RunAttemptID, got.TurnID
	return value, nil
}

// Uses the live Runtime fixture's actual mTLS reader and an isolated Guard
// schema. Decision, policy, risk, human approval actor, and executor
// revocation are fixtures. The endpoint only invokes the necessary-only gate.
func liveRuntimePermitPreflight(t *testing.T, ctx context.Context, required func(string) string,
	roots *x509.CertPool, ca []byte, runtime *RuntimeGuardExecutionAuthorityClient,
	snapshot RuntimeExecutionAuthoritySnapshot) func(string, error, int) {
	t.Helper()
	cfg, err := pgx.ParseConfig(required("GUARD_RUNTIME_TEST_FIXTURE_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	admin := stdlib.OpenDB(*cfg)
	t.Cleanup(func() { admin.Close() })
	schema := fmt.Sprintf("guard_runtime_permit_%d", time.Now().UnixNano())
	if _, err := admin.ExecContext(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := admin.ExecContext(context.Background(), "DROP SCHEMA "+schema+" CASCADE"); err != nil {
			t.Error(err)
		}
	})
	cfg.RuntimeParams["search_path"] = schema
	db := stdlib.OpenDB(*cfg)
	t.Cleanup(func() { db.Close() })
	independent := stdlib.OpenDB(*cfg)
	t.Cleanup(func() { independent.Close() })
	if err := postgres.Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	store, err := postgres.NewWithTrustedSchema(db, schema)
	if err != nil {
		t.Fatal(err)
	}
	sub := action.ActionSubmission{
		SchemaVersion: "action-submission.v1", RunID: snapshot.RunID,
		DecisionID: "fixture-decision", PlanID: "fixture-plan", PlanHash: strings.Repeat("a", 64), StepID: "fixture-step",
		Capability:  action.ActionCapabilitySelector{ID: "sre.metrics.read", Version: "1.0.0"},
		ResourceRef: "fixture-resource", Arguments: json.RawMessage(`{"name":"metric"}`),
	}
	raw, err := json.Marshal(sub)
	if err != nil {
		t.Fatal(err)
	}
	op, created, err := store.Accept(ctx, snapshot.TenantID, "live-runtime-permit", raw)
	if err != nil || !created || op.Status != "ACCEPTED" {
		t.Fatalf("accepted fixture: %+v %v", op, err)
	}
	resolved := action.ActionRequest{
		SchemaVersion: "action-request.v1", TenantID: snapshot.TenantID, SubjectID: "subject-1", ActorID: "subject-1",
		WorkloadID: "runtime", AgentID: snapshot.AgentID, RunID: sub.RunID, DecisionID: sub.DecisionID,
		PlanID: sub.PlanID, PlanHash: sub.PlanHash, StepID: sub.StepID, OperationID: op.OperationID,
		Capability:  action.ActionCapabilityRef{ID: sub.Capability.ID, Version: sub.Capability.Version, ContractSHA256: strings.Repeat("b", 64)},
		ResourceRef: sub.ResourceRef, Arguments: sub.Arguments, ToolBindingDigest: strings.Repeat("c", 64), PolicyVersion: "policy-1", Audience: "executor",
	}
	hash, err := action.ActionHash(resolved)
	if err != nil {
		t.Fatal(err)
	}
	binding := approval.Binding{TenantID: resolved.TenantID, OperationID: resolved.OperationID, ActionHash: hash, PolicyVersion: resolved.PolicyVersion}
	writer, err := approval.NewPostgres(db, schema)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := approval.NewPostgres(independent, schema)
	if err != nil {
		t.Fatal(err)
	}
	const approvalID = "fixture-runtime-approval"
	expiry := time.Now().UTC().Add(2 * time.Minute).Truncate(time.Microsecond)
	pending, err := writer.Create(ctx, binding, approvalID, resolved.ActorID, expiry)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Ledger().Decide(ctx, approval.Decision{
		ID: "fixture-decision-receipt", ApprovalID: approvalID, Binding: binding, Reviewer: "fixture-reviewer", Outcome: approval.Approved,
	}, pending.Revision); err != nil {
		t.Fatal(err)
	}
	base := liveRuntimePermitAuthority{runtime: runtime, binding: snapshot, value: issuer.Authorization{
		TenantID: resolved.TenantID, RunID: resolved.RunID, ApprovalRef: approvalID, RiskRevision: "fixture-risk-1",
		DecisionID: resolved.DecisionID, PlanID: resolved.PlanID, PlanHash: resolved.PlanHash, StepID: resolved.StepID,
		CapabilityID: resolved.Capability.ID, CapabilityVersion: resolved.Capability.Version, CapabilityContractSHA256: resolved.Capability.ContractSHA256,
		ActionHash: hash, ToolBindingDigest: resolved.ToolBindingDigest, PolicyVersion: resolved.PolicyVersion, Audience: resolved.Audience, ValidUntil: expiry,
	}}
	risk := liveReviewerPermitRisk{value: issuer.RiskEvidence{
		Binding: issuer.ReviewBinding(binding), DecisionID: "fixture-risk-decision-1", Revision: base.value.RiskRevision,
		PolicyDigest: strings.Repeat("a", 64), EvidenceDigest: strings.Repeat("b", 64),
		RevocationEpoch: 1, Status: issuer.RiskAllowed, IssuedAt: time.Now().UTC().Add(-time.Minute), ValidUntil: expiry,
	}}
	reviewBound, err := issuer.NewReviewBoundAuthority(base, reader, risk, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	permitLedger, err := postgres.NewPermitIssuerLedger(store)
	if err != nil {
		t.Fatal(err)
	}
	service, err := issuer.New(issuer.Config{IssuerIdentity: "spiffe://platform.example/ns/guard/sa/issuer", MaxTTL: 2 * time.Minute, Now: time.Now}, reviewBound, permitLedger)
	if err != nil {
		t.Fatal(err)
	}
	permit, err := service.Issue(ctx, resolved)
	if err != nil {
		t.Fatal(err)
	}
	values := permit.Draft.Values()
	if values.RuntimeAttemptID != snapshot.RunAttemptID || values.TurnID != snapshot.TurnID || values.RunID != snapshot.RunID || values.ActionHash != hash {
		t.Fatalf("Permit did not bind actual Runtime identity: %+v", values)
	}
	replay, err := service.Issue(ctx, resolved)
	if err != nil || replay != permit {
		t.Fatalf("active replay: %+v %v", replay, err)
	}
	intent, err := store.ClaimResolvedActionIntent(ctx, permit.PermitID, resolved)
	if err != nil {
		t.Fatal(err)
	}
	strict, err := postgres.NewApprovalBoundPreEffectLedger(store)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(ca)
	if block == nil {
		t.Fatal("missing CA certificate")
	}
	root, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	const executorID = "spiffe://platform.example/ns/sandbox/sa/executor"
	executorCert, err := tls.LoadX509KeyPair(required("GUARD_RUNTIME_EXECUTOR_CERT"), required("GUARD_RUNTIME_EXECUTOR_KEY"))
	if err != nil {
		t.Fatal(err)
	}
	expectedCredential := executorpep.ExecutorCredential{
		SPIFFEID:        executorID,
		LeafSHA256:      sha256.Sum256(executorCert.Certificate[0]),
		TrustRootSHA256: sha256.Sum256(root.Raw),
	}
	currentSource, err := executorpep.NewIssuerLiveAuthority(reviewBound)
	if err != nil {
		t.Fatal(err)
	}
	live := liveReviewerExecutorAuthority(func(ctx context.Context, peer executorpep.ExecutorCredential, permitID, attemptID string, a action.ActionRequest) (issuer.Authorization, error) {
		if peer != expectedCredential || permitID != permit.PermitID || attemptID != intent.AttemptID {
			return issuer.Authorization{}, executorpep.ErrLiveDenied
		}
		return currentSource.VerifyResolvedCurrent(ctx, peer, permitID, attemptID, a)
	})
	gate, err := executorpep.NewResolvedGate(executorpep.ResolvedBinding{
		Binding:           executorpep.Binding{ExecutorSPIFFEID: executorID, TenantID: resolved.TenantID, Audience: resolved.Audience, ClientRoot: root},
		ToolBindingDigest: resolved.ToolBindingDigest,
	}, strict, live, activeCredentialFixture{})
	if err != nil {
		t.Fatal(err)
	}
	load := func(prefix string) tls.Certificate {
		t.Helper()
		cert, err := tls.LoadX509KeyPair(required(prefix+"_CERT"), required(prefix+"_KEY"))
		if err != nil {
			t.Fatal(err)
		}
		return cert
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		err := gate.Check(r.Context(), r.TLS, permit.PermitID, intent.AttemptID, resolved)
		switch {
		case err == nil:
			w.WriteHeader(http.StatusNoContent)
		case errors.Is(err, executorpep.ErrBlocked):
			w.WriteHeader(http.StatusForbidden)
		case errors.Is(err, executorpep.ErrUnavailable):
			w.WriteHeader(http.StatusServiceUnavailable)
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots, Certificates: []tls.Certificate{load("GUARD_RUNTIME_PEP")}}
	server.StartTLS()
	t.Cleanup(server.Close)
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, Certificates: []tls.Certificate{executorCert}}}}
	t.Cleanup(client.CloseIdleConnections)
	check := func(want int) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, server.URL, nil)
		if err != nil {
			t.Fatal(err)
		}
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if res.StatusCode != want {
			t.Fatalf("Runtime-backed PEP status=%d want=%d", res.StatusCode, want)
		}
	}
	counts := func() {
		t.Helper()
		var p, e, i, a, o, u, approvalEvents int
		if err := independent.QueryRowContext(ctx, `SELECT
			(SELECT count(*) FROM guard_permits),
			(SELECT count(*) FROM guard_permit_authority_evidence),
			(SELECT count(*) FROM guard_operation_intents),
			(SELECT count(*) FROM guard_execution_audit),
			(SELECT count(*) FROM guard_provider_observations),
			(SELECT count(*) FROM guard_operation_unknown_events),
			(SELECT count(*) FROM guard_approval_events)`).Scan(&p, &e, &i, &a, &o, &u, &approvalEvents); err != nil || p != 1 || e != 1 || i != 1 || a != 1 || o != 0 || u != 0 || approvalEvents != 2 {
			t.Fatalf("Runtime-backed gate changed ledger: %d/%d/%d/%d/%d/%d approval_events=%d err=%v", p, e, i, a, o, u, approvalEvents, err)
		}
	}
	check(http.StatusNoContent)
	counts()
	t.Log("GUARD_RUNTIME_PERMIT_GATE_PASS phase=active runtime=live decision_risk_executor_revocation=fixture permits=1 dispatch_audit=1 provider_observations=0 production=false")
	return func(stage string, wantErr error, wantStatus int) {
		t.Helper()
		// Local approval and pre-effect evidence remain valid. Only the
		// independently read Runtime authority changed.
		if err := strict.InspectResolvedPreEffectLedger(ctx, permit.PermitID, intent.AttemptID, resolved); err != nil {
			t.Fatalf("%s changed local approval/claim: %v", stage, err)
		}
		got, err := service.Issue(ctx, resolved)
		outcome := "denied"
		switch {
		case wantErr == nil:
			// Restoration must return the original immutable receipt, not
			// mint a second Permit or extend the old one's expiry.
			if err != nil || got != permit {
				t.Fatalf("%s changed original Permit: %+v %v", stage, got, err)
			}
			outcome = "original"
		case !errors.Is(err, wantErr) || got != (issuer.ScopedPermit{}):
			t.Fatalf("%s replay returned %+v err=%v, want %v and zero Permit", stage, got, err, wantErr)
		case errors.Is(wantErr, issuer.ErrUnavailable):
			outcome = "unavailable"
		}
		check(wantStatus)
		counts()
		t.Logf("GUARD_RUNTIME_PERMIT_GATE_PASS phase=%s runtime=live replay=%s pep_status=%d approval=active permits=1 dispatch_audit=1 provider_observations=0 production=false", stage, outcome, wantStatus)
	}
}
