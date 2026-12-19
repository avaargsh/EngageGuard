package admission

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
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

type liveReviewerResolvedFixture struct{ value action.ActionRequest }

func (f liveReviewerResolvedFixture) ResolveReviewAction(context.Context, postgres.AcceptedSubmission) (action.ActionRequest, error) {
	return f.value, nil
}

// One opt-in process retains its actual Guard ACP client and mTLS review
// handler throughout the authority transitions. The action resolver is a
// fixture; accepted intent and approval state use real PostgreSQL adapters.
func TestExternalLiveACPReviewerClient(t *testing.T) {
	if os.Getenv("GUARD_LIVE_REVIEWER") != "1" {
		t.Skip("requires pinned external ACP reviewer authority")
	}
	required := func(name string) string {
		t.Helper()
		value := os.Getenv(name)
		if value == "" {
			t.Fatalf("missing external reviewer fixture %s", name)
		}
		return value
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	dir := required("GUARD_REVIEWER_CERT_DIR")
	loadCert := func(name string) tls.Certificate {
		t.Helper()
		cert, err := tls.LoadX509KeyPair(filepath.Join(dir, name+".crt"), filepath.Join(dir, name+".key"))
		if err != nil {
			t.Fatal(err)
		}
		return cert
	}
	cert := loadCert("client")
	roots := x509.NewCertPool()
	raw, err := os.ReadFile(filepath.Join(dir, "ca.crt"))
	if err != nil || !roots.AppendCertsFromPEM(raw) {
		t.Fatal("missing reviewer authority trust anchor")
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		t.Fatal("missing reviewer CA certificate")
	}
	root, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	p := approval.Principal{TenantID: "tenant-a", ActorID: "reviewer-1"}
	client, err := NewACPReviewerClient(required("GUARD_REVIEWER_ORIGIN"),
		"spiffe://reviewer.test/ns/acp/sa/authority", p.TenantID, roots, cert)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()

	config, err := pgx.ParseConfig(required("GUARD_REVIEWER_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	admin := stdlib.OpenDB(*config)
	defer admin.Close()
	schema := fmt.Sprintf("guard_reviewer_live_%d", time.Now().UnixNano())
	if _, err := admin.ExecContext(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := admin.ExecContext(context.Background(), "DROP SCHEMA "+schema+" CASCADE"); err != nil {
			t.Error(err)
		}
	}()
	config.RuntimeParams["search_path"] = schema
	db := stdlib.OpenDB(*config)
	defer db.Close()
	independent := stdlib.OpenDB(*config)
	defer independent.Close()
	if err := postgres.Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	store, err := postgres.NewWithTrustedSchema(db, schema)
	if err != nil {
		t.Fatal(err)
	}
	submission := action.ActionSubmission{
		SchemaVersion: "action-submission.v1",
		RunID:         "run", DecisionID: "decision", PlanID: "plan", PlanHash: strings.Repeat("a", 64),
		StepID: "step", Capability: action.ActionCapabilitySelector{ID: "sre.metrics.read", Version: "1.0.0"},
		ResourceRef: "resource", Arguments: json.RawMessage(`{"name":"metric"}`),
	}
	submitted, err := json.Marshal(submission)
	if err != nil {
		t.Fatal(err)
	}
	op, created, err := store.Accept(ctx, p.TenantID, "reviewer-live-submission", submitted)
	if err != nil || !created || op.Status != "ACCEPTED" {
		t.Fatalf("accepted intent: %+v %v", op, err)
	}
	operation := op.OperationID
	resolved := action.ActionRequest{
		SchemaVersion: "action-request.v1",
		TenantID:      p.TenantID, SubjectID: "subject", ActorID: "requester", WorkloadID: "runtime", AgentID: "agent",
		RunID: submission.RunID, DecisionID: submission.DecisionID, PlanID: submission.PlanID, PlanHash: submission.PlanHash,
		StepID: submission.StepID, OperationID: operation,
		Capability:  action.ActionCapabilityRef{ID: submission.Capability.ID, Version: submission.Capability.Version, ContractSHA256: strings.Repeat("b", 64)},
		ResourceRef: submission.ResourceRef, Arguments: submission.Arguments,
		ToolBindingDigest: strings.Repeat("c", 64), PolicyVersion: "policy-1", Audience: "executor",
	}
	hash, err := action.ActionHash(resolved)
	if err != nil {
		t.Fatal(err)
	}
	binding := approval.Binding{TenantID: p.TenantID, OperationID: operation, ActionHash: hash, PolicyVersion: resolved.PolicyVersion}
	ledger, err := approval.NewPostgres(db, schema)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := approval.NewPostgres(independent, schema)
	if err != nil {
		t.Fatal(err)
	}
	const approvalID = "live-approval"
	pending, err := ledger.Create(ctx, binding, approvalID, "requester", time.Now().UTC().Truncate(time.Microsecond).Add(5*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	authority, err := NewComposedReviewAuthority(store, liveReviewerResolvedFixture{value: resolved}, client)
	if err != nil {
		t.Fatal(err)
	}
	identity, err := approval.NewMTLSReviewIdentity("reviewer.test", map[string]approval.Principal{
		"spiffe://reviewer.test/reviewer/reviewer-1": p,
	}, root)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := identity.Handler(authority, ledger)
	if err != nil {
		t.Fatal(err)
	}
	reviewServer := httptest.NewUnstartedServer(handler)
	reviewServer.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs: roots, Certificates: []tls.Certificate{loadCert("review-server")}}
	reviewServer.StartTLS()
	defer reviewServer.Close()

	newHTTP := func(c tls.Certificate) *http.Client {
		return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS13, RootCAs: roots, Certificates: []tls.Certificate{c},
		}}}
	}
	reviewer := newHTTP(loadCert("reviewer"))
	defer reviewer.CloseIdleConnections()
	workload := newHTTP(cert)
	defer workload.CloseIdleConnections()
	post := func(c *http.Client, verb, body string, want int) []byte {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, reviewServer.URL+"/internal/v1/approvals:"+verb, bytes.NewBufferString(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		res, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		data, err := io.ReadAll(io.LimitReader(res.Body, 4096))
		if err != nil || res.StatusCode != want {
			t.Fatalf("review %s: status=%d want=%d err=%v body=%s", verb, res.StatusCode, want, err, data)
		}
		return data
	}
	decision := fmt.Sprintf(`{"operation_id":%q,"approval_id":%q,"decision_id":"live-decision","outcome":"APPROVED","expected_revision":1}`, operation, approvalID)
	query := fmt.Sprintf(`{"operation_id":%q,"approval_id":%q}`, operation, approvalID)
	revoke := fmt.Sprintf(`{"operation_id":%q,"approval_id":%q,"revocation_id":"no-revoke-permission","expected_revision":2}`, operation, approvalID)
	check := func(principal approval.Principal, op, digest string, permission approval.Permission, want error) {
		t.Helper()
		if got := client.AuthorizeReviewer(ctx, principal, op, digest, permission); !errors.Is(got, want) {
			t.Fatalf("reviewer permission %s: got %v want %v", permission, got, want)
		}
	}
	counts := func(events int, want approval.Record) {
		t.Helper()
		got, err := reader.Get(ctx, binding, approvalID)
		if err != nil || got != want {
			t.Fatalf("independent approval read: %+v want %+v: %v", got, want, err)
		}
		var n, operations, permits, effects int
		err = independent.QueryRowContext(ctx, "SELECT (SELECT count(*) FROM guard_approval_events),(SELECT count(*) FROM guard_action_operations),(SELECT count(*) FROM guard_permits),(SELECT count(*) FROM guard_execution_audit)").Scan(&n, &operations, &permits, &effects)
		if err != nil || n != events || operations != 1 || permits != 0 || effects != 0 {
			t.Fatalf("durable state events=%d operations=%d permits=%d effects=%d err=%v", n, operations, permits, effects, err)
		}
	}
	evidenceResolver, err := NewReviewerActionEvidenceResolver(store, liveReviewerResolvedFixture{value: resolved})
	if err != nil {
		t.Fatal(err)
	}
	evidenceHandler, err := NewReviewerActionEvidenceHandler(evidenceResolver, reviewerEvidenceTestPeer, p.TenantID)
	if err != nil {
		t.Fatal(err)
	}
	evidenceServer, err := NewReviewerActionEvidenceMTLSServer("127.0.0.1:0", evidenceHandler, loadCert("evidence-server"), roots)
	if err != nil {
		t.Fatal(err)
	}
	evidenceListener, err := net.Listen("tcp", evidenceServer.Addr)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = evidenceServer.ServeTLS(evidenceListener, "", "") }()
	defer evidenceServer.Close()
	counts(1, pending)
	// The parent issues only this independently computed action digest and
	// operation. Each message is acknowledged before the next PG mutation.
	fmt.Printf("GUARD_LIVE_REVIEWER_READY %s %s https://%s\n", operation, hash, evidenceListener.Addr().String())
	var approved approval.Record
	var receipt []byte
	scanner := bufio.NewScanner(os.Stdin)
	for _, phase := range []string{"absent", "absent", "active", "acl_drift", "restored", "revoked", "revoked", "revoked"} {
		if !scanner.Scan() || scanner.Text() != phase {
			t.Fatalf("missing/out-of-order fixture phase %s: %v", phase, scanner.Err())
		}
		switch phase {
		case "absent":
			check(p, operation, hash, approval.DecidePermission, approval.ErrForbidden)
			post(reviewer, "decide", decision, http.StatusForbidden)
			counts(1, pending)
		case "acl_drift":
			check(p, operation, hash, approval.DecidePermission, approval.ErrAuthority)
			post(reviewer, "decide", decision, http.StatusServiceUnavailable)
			counts(2, approved)
		case "active", "restored":
			check(p, operation, hash, approval.DecidePermission, nil)
			check(p, operation, hash, approval.DecidePermission, nil)
			other := p
			other.ActorID = "different-reviewer"
			check(other, operation, hash, approval.DecidePermission, approval.ErrForbidden)
			check(p, "11111111-1111-4111-8111-111111111112", hash, approval.DecidePermission, approval.ErrForbidden)
			check(p, operation, strings.Repeat("b", 64), approval.DecidePermission, approval.ErrForbidden)
			check(p, operation, hash, approval.QueryPermission, approval.ErrForbidden)
			check(p, operation, hash, approval.RevokePermission, approval.ErrForbidden)
			post(workload, "decide", decision, http.StatusUnauthorized)
			got := post(reviewer, "decide", decision, http.StatusOK)
			if phase == "active" {
				receipt = got
				approved, err = reader.Get(ctx, binding, approvalID)
				if err != nil || approved.Revision != 2 || approved.Status != approval.Approved ||
					approved.Reviewer != p.ActorID || approved.DecisionID != "live-decision" {
					t.Fatalf("durable decision: %+v %v", approved, err)
				}
			}
			if !bytes.Equal(got, receipt) || !bytes.Equal(post(reviewer, "decide", decision, http.StatusOK), receipt) {
				t.Fatal("exact decision retry changed its receipt")
			}
			post(reviewer, "query", query, http.StatusForbidden)
			post(reviewer, "revoke", revoke, http.StatusForbidden)
			counts(2, approved)
		case "revoked":
			check(p, operation, hash, approval.DecidePermission, approval.ErrForbidden)
			post(reviewer, "decide", decision, http.StatusForbidden)
			// Revoking a reviewer's permission is not itself revoking their
			// historical approval. A separate approval/Permit lifecycle applies.
			counts(2, approved)
		}
		fmt.Printf("GUARD_LIVE_REVIEWER_PASS phase=%s\n", phase)
	}
	if scanner.Scan() || scanner.Err() != nil {
		t.Fatal("unexpected extra fixture phase")
	}
	t.Log("GUARD_LIVE_APPROVAL_LEDGER_PASS operations=1 events=2 permits=0 execution_audit=0 persistent_client=true")
	// Reviewer permission revocation does not revoke the existing approval.
	// Exercise the same operation's actual issuer and strict pre-effect ledger.
	// Run/Decision authority and risk remain explicitly test-only fixtures.
	base := liveReviewerPermitAuthority{value: issuer.Authorization{
		TenantID: resolved.TenantID, RunID: resolved.RunID, RuntimeAttemptID: "fixture-attempt", TurnID: "fixture-turn",
		ApprovalRef: approvalID, RiskRevision: "fixture-risk-1", DecisionID: resolved.DecisionID,
		PlanID: resolved.PlanID, PlanHash: resolved.PlanHash, StepID: resolved.StepID,
		CapabilityID: resolved.Capability.ID, CapabilityVersion: resolved.Capability.Version,
		CapabilityContractSHA256: resolved.Capability.ContractSHA256,
		ActionHash:               hash, ToolBindingDigest: resolved.ToolBindingDigest, PolicyVersion: resolved.PolicyVersion,
		Audience: resolved.Audience, ValidUntil: time.Now().UTC().Add(time.Minute).Truncate(time.Microsecond),
	}}
	risk := liveReviewerPermitRisk{value: issuer.RiskEvidence{
		Binding: issuer.ReviewBinding(binding), DecisionID: "fixture-risk-decision-1",
		Revision: base.value.RiskRevision, PolicyDigest: strings.Repeat("a", 64),
		EvidenceDigest: strings.Repeat("b", 64), RevocationEpoch: 1,
		Status: issuer.RiskAllowed, IssuedAt: time.Now().UTC().Add(-time.Minute),
		ValidUntil: base.value.ValidUntil,
	}}
	reviewBound, err := issuer.NewReviewBoundAuthority(base, reader, risk, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	permitLedger, err := postgres.NewPermitIssuerLedger(store)
	if err != nil {
		t.Fatal(err)
	}
	service, err := issuer.New(issuer.Config{
		IssuerIdentity: "spiffe://reviewer.test/ns/guard/sa/issuer", MaxTTL: 2 * time.Minute, Now: time.Now,
	}, reviewBound, permitLedger)
	if err != nil {
		t.Fatal(err)
	}
	permit, err := service.Issue(ctx, resolved)
	if err != nil {
		t.Fatal(err)
	}
	v := permit.Draft.Values()
	if v.OperationID != operation || v.ActionHash != hash || v.ApprovalRef != approvalID {
		t.Fatalf("Permit lost same-operation approval binding: %+v", v)
	}
	replay, err := service.Issue(ctx, resolved)
	if err != nil || replay != permit {
		t.Fatalf("Permit replay changed durable receipt: %+v %v", replay, err)
	}
	intent, err := store.ClaimResolvedActionIntent(ctx, permit.PermitID, resolved)
	if err != nil {
		t.Fatal(err)
	}
	strict, err := postgres.NewApprovalBoundPreEffectLedger(store)
	if err != nil {
		t.Fatal(err)
	}
	if err := strict.InspectResolvedPreEffectLedger(ctx, permit.PermitID, intent.AttemptID, resolved); err != nil {
		t.Fatalf("approved operation pre-effect inspection: %v", err)
	}
	// Real TLS 1.3 network peer verification with the existing necessary-only
	// PEP. The live adapter re-reads actual approval state through reviewBound,
	// but Run/Decision, risk and executor revocation authorities are fixtures.
	const executorID = "spiffe://reviewer.test/ns/sandbox/sa/executor"
	executorCert := loadCert("executor")
	expectedCredential := executorpep.ExecutorCredential{
		SPIFFEID:        executorID,
		LeafSHA256:      sha256.Sum256(executorCert.Certificate[0]),
		TrustRootSHA256: sha256.Sum256(root.Raw),
	}
	var liveReads atomic.Int32
	currentSource, err := executorpep.NewIssuerLiveAuthority(reviewBound)
	if err != nil {
		t.Fatal(err)
	}
	live := liveReviewerExecutorAuthority(func(ctx context.Context, peer executorpep.ExecutorCredential, permitID, attemptID string, a action.ActionRequest) (issuer.Authorization, error) {
		liveReads.Add(1)
		digest, err := action.ActionHash(a)
		if err != nil || peer != expectedCredential || permitID != permit.PermitID ||
			attemptID != intent.AttemptID || digest != hash {
			return issuer.Authorization{}, executorpep.ErrLiveDenied
		}
		return currentSource.VerifyResolvedCurrent(ctx, peer, permitID, attemptID, a)
	})
	gate, err := executorpep.NewResolvedGate(executorpep.ResolvedBinding{
		Binding: executorpep.Binding{
			ExecutorSPIFFEID: executorID, TenantID: resolved.TenantID,
			Audience: resolved.Audience, ClientRoot: root,
		},
		ToolBindingDigest: resolved.ToolBindingDigest,
	}, strict, live, activeCredentialFixture{})
	if err != nil {
		t.Fatal(err)
	}
	// The test-only endpoint takes all effect bindings from the accepted
	// fixture, never from the caller. It has no dispatch/provider code.
	pepServer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		err := gate.Check(r.Context(), r.TLS, permit.PermitID, intent.AttemptID, resolved)
		switch {
		case err == nil:
			w.WriteHeader(http.StatusNoContent)
		case errors.Is(err, executorpep.ErrBlocked):
			w.WriteHeader(http.StatusForbidden)
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	pepServer.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs: roots, Certificates: []tls.Certificate{loadCert("review-server")}}
	pepServer.StartTLS()
	defer pepServer.Close()
	executor := newHTTP(executorCert)
	defer executor.CloseIdleConnections()
	checkPEP := func(c *http.Client, want int, reads int32) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, pepServer.URL, nil)
		if err != nil {
			t.Fatal(err)
		}
		res, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if res.StatusCode != want || liveReads.Load() != reads {
			t.Fatalf("PEP status=%d want=%d live_reads=%d want=%d", res.StatusCode, want, liveReads.Load(), reads)
		}
	}
	checkPEP(executor, http.StatusNoContent, 2)
	// Same CA, valid TLS, but neither a Guard workload nor a human reviewer
	// can impersonate the separately pinned executor identity.
	checkPEP(workload, http.StatusForbidden, 2)
	checkPEP(reviewer, http.StatusForbidden, 2)
	// Separate, trusted test-side approval revocation (not the revoked reviewer).
	if _, err := ledger.Ledger().Revoke(ctx, approval.Revocation{
		ID: "live-approval-revoke", ApprovalID: approvalID, Binding: binding, Actor: "security-reviewer",
	}, approved.Revision); err != nil {
		t.Fatal(err)
	}
	if got, err := service.Issue(ctx, resolved); !errors.Is(err, issuer.ErrDenied) || got != (issuer.ScopedPermit{}) {
		t.Fatalf("revoked approval returned Permit: %+v %v", got, err)
	}
	if err := strict.InspectResolvedPreEffectLedger(ctx, permit.PermitID, intent.AttemptID, resolved); !errors.Is(err, postgres.ErrPreEffectBlocked) {
		t.Fatalf("revoked approval did not fence pre-effect: %v", err)
	}
	checkPEP(executor, http.StatusForbidden, 3)
	// Claim commits a pre-dispatch audit, not an external provider effect.
	// Require the exact bound audit as well as the absence of provider/UNKNOWN
	// evidence. This fixture never calls a provider.
	var permits, evidence, intents, events, audits, boundAudits, observations, unknowns int
	if err := independent.QueryRowContext(ctx, `
		SELECT (SELECT count(*) FROM guard_permits),
		       (SELECT count(*) FROM guard_permit_authority_evidence),
		       (SELECT count(*) FROM guard_operation_intents),
		       (SELECT count(*) FROM guard_approval_events),
		       (SELECT count(*) FROM guard_execution_audit),
		       (SELECT count(*) FROM guard_execution_audit WHERE tenant_id=$1 AND operation_id=$2::uuid
		          AND permit_id=$3::uuid AND attempt_id=$4::uuid AND action_hash=$5
		          AND event_type='guard.operation.dispatching.v1'),
		       (SELECT count(*) FROM guard_provider_observations),
		       (SELECT count(*) FROM guard_operation_unknown_events)
	`, resolved.TenantID, operation, permit.PermitID, intent.AttemptID, hash).
		Scan(&permits, &evidence, &intents, &events, &audits, &boundAudits, &observations, &unknowns); err != nil || permits != 1 || evidence != 1 || intents != 1 || events != 3 || audits != 1 || boundAudits != 1 || observations != 0 || unknowns != 0 {
		t.Fatalf("unexpected terminal ledger permits=%d evidence=%d intents=%d events=%d audits=%d bound_audits=%d provider_observations=%d unknown_events=%d err=%v", permits, evidence, intents, events, audits, boundAudits, observations, unknowns, err)
	}
	t.Log("ACP_GUARD_SAME_OPERATION_PERMIT_PASS permits=1 evidence=1 intents=1 approval_events=3 effects=0 approval_revoked=denied authority=fixture production=false dispatch_audit=1 bound_audit=1 provider_observations=0 unknown_events=0")
	t.Log("ACP_GUARD_SAME_OPERATION_MTLS_PEP_PASS live_reads=3 executor=necessary_only wrong_peer=denied approval_revoked=denied dispatch=absent authority=fixture production=false")
}

type liveReviewerPermitAuthority struct{ value issuer.Authorization }

func (f liveReviewerPermitAuthority) VerifyIssue(context.Context, action.ActionRequest) (issuer.Authorization, error) {
	return f.value, nil
}

type liveReviewerPermitRisk struct{ value issuer.RiskEvidence }

func (f liveReviewerPermitRisk) ReadCurrentRisk(context.Context, issuer.ReviewBinding, string) (issuer.RiskEvidence, error) {
	return f.value, nil
}

// Only supplied by this interop test; not an independently deployed live
// authority or effect-time enforcement implementation.
type liveReviewerExecutorAuthority func(context.Context, executorpep.ExecutorCredential, string, string, action.ActionRequest) (issuer.Authorization, error)

func (f liveReviewerExecutorAuthority) VerifyResolvedCurrent(ctx context.Context, peer executorpep.ExecutorCredential, permitID, attemptID string, a action.ActionRequest) (issuer.Authorization, error) {
	return f(ctx, peer, permitID, attemptID, a)
}

// activeCredentialFixture is test-only; it is not an independent registry.
type activeCredentialFixture struct{}

func (activeCredentialFixture) ReadCurrentCredential(_ context.Context, scope executorpep.CredentialScope) (executorpep.CredentialObservation, error) {
	return executorpep.CredentialObservation{Scope: scope, Revision: 1, ValidUntil: time.Now().Add(25 * time.Second)}, nil
}
