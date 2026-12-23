package admission

// This optional fixture joins the *same* recovered Run and original accepted
// operation to real PostgreSQL approval, independently signed Risk Authority,
// one-time issuance/claim and a real mTLS pre-effect gate. It does not expose
// an executor endpoint in a production service or publish a result.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"github.com/avaargsh/EngageGuard/internal/provider"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/avaargsh/EngageGuard/internal/acceptance/postgres"
	"github.com/avaargsh/EngageGuard/internal/action"
	"github.com/avaargsh/EngageGuard/internal/approval"
	"github.com/avaargsh/EngageGuard/internal/executorpep"
	"github.com/avaargsh/EngageGuard/internal/issuer"
	"github.com/avaargsh/EngageGuard/internal/riskauthority"
	"github.com/jackc/pgx/v5"
)

type metricsRole struct{ DSN, Role string }
type metricsPermitFixture struct {
	ApprovalWriter, ApprovalReader, Issuer, Claimer, Risk, Preflight, Reconcile metricsRole
	Result                                                                      metricsRole
	ResultPin                                                                   string
}

func provisionMetricsPermitFixture(t *testing.T, admin *sql.DB, base *pgx.ConnConfig, asDSN func(*pgx.ConnConfig) string) *metricsPermitFixture {
	t.Helper()
	return provisionMetricsPermitFixtureWithPin(t, admin, base, asDSN, "")
}

// A literal owner-install test already has an independently attested v21
// catalog pin. Reuse the same least-privilege role grants, without rerunning
// the deliberately non-idempotent owner migration.
func provisionMetricsPermitFixtureWithPin(t *testing.T, admin *sql.DB, base *pgx.ConnConfig, asDSN func(*pgx.ConnConfig) string, installedPin string) *metricsPermitFixture {
	t.Helper()
	ctx := context.Background()
	run := func(q string) {
		t.Helper()
		if _, err := admin.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	riskStore, err := riskauthority.NewPostgres(admin, "guard_metrics_risk")
	if err != nil {
		t.Fatal(err)
	}
	if err = riskStore.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	newRole := func(kind, schema string, grants ...string) metricsRole {
		t.Helper()
		var secret [24]byte
		if _, err := rand.Read(secret[:]); err != nil {
			t.Fatal(err)
		}
		pass := hex.EncodeToString(secret[:])
		role := "guard_metrics_" + kind + "_" + pass[:16]
		run("CREATE ROLE " + role + " LOGIN PASSWORD '" + pass + "'")
		t.Cleanup(func() {
			if _, err := admin.Exec("DROP OWNED BY " + role); err != nil {
				t.Error(err)
			}
			if _, err := admin.Exec("DROP ROLE " + role); err != nil {
				t.Error(err)
			}
		})
		run("GRANT USAGE ON SCHEMA " + schema + " TO " + role)
		for _, grant := range grants {
			run("GRANT " + grant + " TO " + role)
		}
		cfg := base.Copy()
		cfg.User, cfg.Password = role, pass
		return metricsRole{asDSN(cfg), role}
	}
	f := &metricsPermitFixture{
		ApprovalWriter: newRole("approval_writer", "guard_bound", "SELECT, INSERT ON guard_approval_events"),
		ApprovalReader: newRole("approval_reader", "guard_bound", "SELECT ON guard_approval_events"),
		Issuer:         newRole("issuer", "guard_bound", "SELECT, INSERT ON guard_permits, guard_permit_authority_evidence", "SELECT ON guard_action_operations, guard_accepted_submission_snapshots"),
		Claimer:        newRole("claimer", "guard_bound", "SELECT ON guard_permits, guard_permit_authority_evidence", "SELECT (tenant_id,permit_id,prior_state) ON guard_permit_revocations", "SELECT (tenant_id,operation_id,permit_id,attempt_id,action_hash) ON guard_operation_unknown_events", "UPDATE (state, claimed_at) ON guard_permits", "SELECT, INSERT ON guard_operation_intents, guard_execution_audit"),
		Risk:           newRole("risk", "guard_metrics_risk", "SELECT ON guard_metrics_risk.risk_schema_migrations", "SELECT, INSERT ON guard_metrics_risk.risk_policy_versions,guard_metrics_risk.risk_decisions,guard_metrics_risk.risk_revocations", "UPDATE (decision_id) ON guard_metrics_risk.risk_decisions"),
		Preflight:      newRole("preflight", "guard_bound", "SELECT ON guard_permits,guard_permit_authority_evidence,guard_operation_intents,guard_execution_audit,guard_operation_unknown_events,guard_approval_events"),
		Reconcile:      newRole("reconcile", "guard_bound", "SELECT ON guard_permits,guard_operation_intents,guard_execution_audit,guard_operation_unknown_events,guard_provider_observations", "UPDATE (state) ON guard_operation_intents", "INSERT ON guard_operation_unknown_events,guard_provider_observations"),
	}
	if os.Getenv("GUARD_EXTERNAL_KNOWN_READ") == "1" {
		pin := installedPin
		if pin == "" {
			var err error
			pin, err = postgres.InstallKnownReadResultCandidate(ctx, admin, "guard_bound")
			if err != nil {
				t.Fatal(err)
			}
		}
		f.ResultPin = pin
		f.Result = newRole("result", "guard_bound", "SELECT ON guard_schema_migrations,guard_operation_intents,guard_permits,guard_permit_authority_evidence,guard_execution_audit,guard_operation_unknown_events", "SELECT,INSERT ON guard_known_read_results", "UPDATE (state) ON guard_operation_intents")
	}
	if err := postgres.VerifyPermitRoleSeparation(ctx, admin, "guard_bound", f.Issuer.Role, f.Claimer.Role); err != nil {
		t.Fatal(err)
	}
	if err := approval.VerifyApprovalRoleSeparation(ctx, admin, "guard_bound", f.ApprovalWriter.Role, f.ApprovalReader.Role); err != nil {
		t.Fatal(err)
	}
	return f
}

// The reviewer grant is independently provisioned for one exact action; it is
// intentionally not a synthetic claim about a real person's approval or ACP's
// production reviewer registry.
type fixtureMetricsReviewer struct {
	principal       approval.Principal
	operation, hash string
}

func (g fixtureMetricsReviewer) AuthorizeReviewer(ctx context.Context, p approval.Principal, op, hash string, permission approval.Permission) error {
	if ctx.Err() != nil || p != g.principal || op != g.operation || hash != g.hash {
		return approval.ErrForbidden
	}
	switch permission {
	case approval.QueryPermission, approval.DecidePermission, approval.RevokePermission:
		return nil
	}
	return approval.ErrForbidden
}

// Fixture policy is closed to one operator-provisioned read-only capability,
// resource, exact reviewed hash, original identity and current release binding.
// It never grants any other action, even another metrics query.
type fixtureMetricsPolicy struct {
	Tenant, Subject, Actor, Workload, Operation, ActionHash, Contract, Binding, Policy, Audience string
	PromOrigin, Query                                                                            string
}

func validMetricsFixtureOrigin(origin string) bool {
	u, err := url.Parse(origin)
	return err == nil && u.Scheme == "http" && u.Hostname() == "127.0.0.1" && u.Port() != "" && u.User == nil && u.Path == "" && !u.ForceQuery && u.RawQuery == "" && u.Fragment == ""
}
func (p fixtureMetricsPolicy) evaluate(a action.ActionRequest) bool {
	h, err := action.ActionHash(a)
	return err == nil && h == p.ActionHash && a.TenantID == p.Tenant && a.SubjectID == p.Subject &&
		a.ActorID == p.Actor && a.WorkloadID == p.Workload && a.OperationID == p.Operation &&
		a.Capability.ID == "sre.metrics.read" && a.Capability.Version == "1.0.0" &&
		a.Capability.ContractSHA256 == p.Contract && a.ResourceRef == "payments" &&
		bytes.Equal(a.Arguments, []byte("{}")) && a.ToolBindingDigest == p.Binding &&
		a.PolicyVersion == p.Policy && a.Audience == p.Audience && p.Audience == "fixture-sre-executor" && p.Query == fixtureMetricQuery && validMetricsFixtureOrigin(p.PromOrigin)
}

type metricsIssueSource struct {
	source                    *originalIdentityReviewActionSource
	policy                    fixtureMetricsPolicy
	approvalRef, riskRevision string
	validUntil                time.Time
}

func (s metricsIssueSource) VerifyIssue(ctx context.Context, input action.ActionRequest) (issuer.Authorization, error) {
	if !s.policy.evaluate(input) {
		return issuer.Authorization{}, issuer.ErrDenied
	}
	actual := localMetricsIssueSource{source: s.source, pin: LocalMetricsPin{Tenant: s.policy.Tenant, Operation: s.policy.Operation, ActionHash: s.policy.ActionHash, ApprovalRef: s.approvalRef, RiskRevision: s.riskRevision, ValidUntil: s.validUntil}}
	return actual.VerifyIssue(ctx, input)
}

type fixtureMetricsCredentialRegistry struct {
	mu       sync.Mutex
	scope    executorpep.CredentialScope
	active   bool
	revision int64
}

func (r *fixtureMetricsCredentialRegistry) ReadCurrentCredential(ctx context.Context, scope executorpep.CredentialScope) (executorpep.CredentialObservation, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if ctx.Err() != nil || !r.active || scope != r.scope {
		return executorpep.CredentialObservation{}, executorpep.ErrLiveDenied
	}
	return executorpep.CredentialObservation{Scope: r.scope, Revision: r.revision, ValidUntil: time.Now().Add(10 * time.Second)}, nil
}

func qualifySameRunMetricsPermit(t *testing.T, ctx context.Context, cfg composedBoundFixture, reader *postgres.OriginalIdentityCandidateReader, resolver *SPIFFEMTLSResolver, verifier *ComposedRunVerifier, principal Principal, operation string, runtimeCA *x509.Certificate, publish func(http.Handler), literal *literalGuardTakeover) {
	t.Helper()
	if cfg.Metrics == nil {
		t.Fatal("explicit isolated metrics roles required")
	}
	f := cfg.Metrics
	pool := func(r metricsRole) *sql.DB {
		t.Helper()
		if !strings.HasPrefix(r.Role, "guard_metrics_") {
			t.Fatal("isolated metrics role required")
		}
		db, _ := openComposedBoundPool(t, ctx, r.DSN, r.Role, cfg.Schema)
		return db
	}
	approvalWriter, err := approval.NewPostgres(pool(f.ApprovalWriter), cfg.Schema)
	if err != nil {
		t.Fatal(err)
	}
	approvalReader, err := approval.NewPostgres(pool(f.ApprovalReader), cfg.Schema)
	if err != nil {
		t.Fatal(err)
	}
	issuerStore, err := postgres.NewWithTrustedSchema(pool(f.Issuer), cfg.Schema)
	if err != nil {
		t.Fatal(err)
	}
	claimStore, err := postgres.NewWithTrustedSchema(pool(f.Claimer), cfg.Schema)
	if err != nil {
		t.Fatal(err)
	}
	preflightStore, err := postgres.NewWithTrustedSchema(pool(f.Preflight), cfg.Schema)
	if err != nil {
		t.Fatal(err)
	}
	riskStore, err := riskauthority.NewPostgres(pool(f.Risk), "guard_metrics_risk")
	if err != nil {
		t.Fatal(err)
	}
	if err = riskStore.VerifySchema(ctx); err != nil {
		t.Fatal(err)
	}
	source, err := newOriginalIdentityReviewActionSource(reader, resolver, verifier)
	if err != nil {
		t.Fatal(err)
	}
	accepted, err := source.ReadAcceptedSubmission(ctx, principal.TenantID, operation)
	if err != nil {
		t.Fatal(err)
	}
	resolved, err := source.ResolveReviewAction(ctx, accepted)
	if err != nil {
		t.Fatal(err)
	}
	hash, err := action.ActionHash(resolved)
	if err != nil {
		t.Fatal(err)
	}
	pinnedBinding := sha256.Sum256([]byte(`{"schema_version":"acp.tool-binding.v1","capability_id":"sre.metrics.read","capability_version":"1.0.0","tool_id":"fixture-sre.metrics.read","tool_version":"1.0.0","audience":"fixture-sre-executor"}`))
	policy := fixtureMetricsPolicy{
		PromOrigin: os.Getenv("GUARD_COMPOSED_METRICS_PROM"), Query: fixtureMetricQuery,
		Tenant: principal.TenantID, Subject: os.Getenv("GUARD_COMPOSED_EXPECTED_ACP_SUBJECT"), Actor: principal.ActorID, Workload: principal.WorkloadID,
		Operation: operation, ActionHash: hash, Contract: resolved.Capability.ContractSHA256, Binding: hex.EncodeToString(pinnedBinding[:]), Policy: resolved.PolicyVersion, Audience: "fixture-sre-executor",
	}
	if !policy.evaluate(resolved) {
		t.Fatalf("metrics fixture scope not authorized: capability=%s resource=%s", resolved.Capability.ID, resolved.ResourceRef)
	}
	for _, mutate := range []func(*action.ActionRequest){
		func(a *action.ActionRequest) { a.TenantID = "foreign-tenant" },
		func(a *action.ActionRequest) { a.ResourceRef = "service:other" },
		func(a *action.ActionRequest) { a.Arguments = json.RawMessage(`{"query":"other"}`) },
		func(a *action.ActionRequest) { a.Capability.ID = "sre.restart" },
		func(a *action.ActionRequest) { a.Audience = "foreign-executor" },
	} {
		bad := resolved
		mutate(&bad)
		if policy.evaluate(bad) {
			t.Fatal("out of scope risk evaluation allowed")
		}
	}

	// All HTTPS endpoints are loopback, with distinct identities and throwaway keys.
	ca, caSigner, roots := newTestTransportCA(t)
	clientFor := func(id string) *http.Client {
		client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS13, RootCAs: roots, Certificates: []tls.Certificate{newTestTLSLeaf(t, ca, caSigner, true, id)},
		}}, Timeout: 15 * time.Second}
		t.Cleanup(client.CloseIdleConnections)
		return client
	}
	post := func(client *http.Client, origin, path string, payload any, want int) []byte {
		t.Helper()
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, origin+path, bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(io.LimitReader(resp.Body, 32768))
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != want {
			t.Fatalf("%s: %d want %d, body %s", path, resp.StatusCode, want, body)
		}
		return body
	}
	serve := func(h http.Handler) *httptest.Server {
		s := httptest.NewUnstartedServer(h)
		s.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots, Certificates: []tls.Certificate{newTestTLSLeaf(t, ca, caSigner, false, "")}}
		s.StartTLS()
		t.Cleanup(s.Close)
		return s
	}
	const reviewerSPIFFE = "spiffe://platform.example/reviewer/isolated-metrics-reviewer"
	const unauthorizedSPIFFE = "spiffe://platform.example/reviewer/isolated-metrics-other"
	reviewer := approval.Principal{TenantID: principal.TenantID, ActorID: "isolated-metrics-reviewer"}
	var reviewAccess ReviewerPermissionSource = fixtureMetricsReviewer{reviewer, operation, hash}
	var afterApproval func()
	var front *literalGuardFront
	if literal != nil {
		front = literal.front
	}
	if os.Getenv("GUARD_COMPOSED_FORMAL_REVIEWER") == "1" {
		reviewAccess, afterApproval = actualFormalReviewerAccess(t, ctx, source, resolved, hash, front)
	}
	reviewAuth, err := NewComposedReviewAuthority(source, source, reviewAccess)
	if err != nil {
		t.Fatal(err)
	}
	identity, err := approval.NewMTLSReviewIdentity("platform.example", map[string]approval.Principal{
		reviewerSPIFFE: reviewer, unauthorizedSPIFFE: {TenantID: principal.TenantID, ActorID: "isolated-metrics-other"},
	}, ca)
	if err != nil {
		t.Fatal(err)
	}
	reviewHandler, err := identity.Handler(reviewAuth, approvalWriter)
	if err != nil {
		t.Fatal(err)
	}
	reviewServer := serve(reviewHandler)
	const approvalID = "isolated-metrics-approval"
	now := time.Now().UTC().Truncate(time.Microsecond)
	until := now.Add(3 * time.Minute)
	binding := approval.Binding{TenantID: principal.TenantID, OperationID: operation, ActionHash: hash, PolicyVersion: resolved.PolicyVersion}
	if front != nil {
		front.prepare(resolved, hash, approvalID, until)
	} else {
		record, err := approvalWriter.Create(ctx, binding, approvalID, resolved.SubjectID, until)
		if err != nil || record.Status != approval.Pending {
			t.Fatalf("pending approval: %v", err)
		}
	}

	rootPublic, rootKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	evalPublic, evalKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	policyDoc, err := json.Marshal(policy)
	if err != nil {
		t.Fatal(err)
	}
	policyDigest := sha256.Sum256(policyDoc)
	riskService, err := riskauthority.NewService(riskauthority.Config{TrustDomain: "platform.example", PolicyRootPublicKey: rootPublic, MaxDecisionTTL: 5 * time.Minute, Now: time.Now}, riskStore)
	if err != nil {
		t.Fatal(err)
	}
	const riskSPIFFE = "spiffe://platform.example/ns/risk-authority/sa/api"
	riskURI, _ := url.Parse(riskSPIFFE)
	riskCertTemplate := &x509.Certificate{SerialNumber: big.NewInt(987), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, URIs: []*url.URL{riskURI}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
	riskKeyPub, riskKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	riskDER, err := x509.CreateCertificate(rand.Reader, riskCertTemplate, ca, riskKeyPub, caSigner)
	if err != nil {
		t.Fatal(err)
	}
	riskServer, err := riskauthority.NewMTLSHTTPServer("127.0.0.1:0", riskauthority.NewHandler(riskService), tls.Certificate{Certificate: [][]byte{riskDER}, PrivateKey: riskKey}, roots, riskSPIFFE)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", riskServer.Addr)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = riskServer.ServeTLS(listener, "", "") }()
	t.Cleanup(func() { _ = riskServer.Close() })
	riskOrigin := "https://" + listener.Addr().String()
	tenantPrefix := "spiffe://platform.example/ns/" + principal.TenantID + "/sa/"
	evaluatorID := tenantPrefix + riskauthority.RoleRiskEvaluator
	manifest := riskauthority.PolicyManifest{SchemaVersion: riskauthority.PolicySchemaV1, TenantID: principal.TenantID, PolicyVersion: resolved.PolicyVersion,
		PolicyDigest: hex.EncodeToString(policyDigest[:]), EvaluatorSPIFFE: evaluatorID, EvaluatorPublicKey: base64.StdEncoding.EncodeToString(evalPublic), PolicyDocument: policyDoc, NotBefore: now.Add(-time.Minute), ExpiresAt: until}
	sign := func(v any, key ed25519.PrivateKey) string {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return base64.StdEncoding.EncodeToString(ed25519.Sign(key, raw))
	}
	post(clientFor("spiffe://platform.example/ns/risk-authority/sa/policy-admin"), riskOrigin, riskauthority.PolicyRegisterPath,
		riskauthority.SignedPolicyManifest{Manifest: manifest, Signature: sign(manifest, rootKey)}, http.StatusCreated)
	// Evaluator owns the signing key and checks the current action independently.
	fresh, err := source.ResolveReviewAction(ctx, accepted)
	if err != nil || !policy.evaluate(fresh) {
		t.Fatal("current exact metrics risk evaluation refused")
	}
	rawFresh, _ := json.Marshal(fresh)
	evidenceDigest := sha256.Sum256(rawFresh)
	const riskID = "11111111-1111-4111-8111-111111111111"
	revision := "risk-" + riskID
	assertion := riskauthority.EvaluationAssertion{SchemaVersion: riskauthority.EvaluationSchemaV1, AssertionID: riskID, TenantID: principal.TenantID, OperationID: operation,
		ActionHash: hash, PolicyVersion: resolved.PolicyVersion, PolicyDigest: manifest.PolicyDigest, EvidenceDigest: hex.EncodeToString(evidenceDigest[:]), Status: riskauthority.StatusAllow, IssuedAt: now, ExpiresAt: until}
	post(clientFor(evaluatorID), riskOrigin, riskauthority.EvaluatePath, riskauthority.SignedEvaluation{Assertion: assertion, Signature: sign(assertion, evalKey)}, http.StatusCreated)
	readerID := tenantPrefix + riskauthority.RoleRiskReader
	riskReaderCert := newTestTLSLeaf(t, ca, caSigner, true, readerID)
	riskReader, err := issuer.NewMTLSCurrentRiskReader(issuer.RiskReaderConfig{Origin: riskOrigin, ExpectedServerSPIFFE: riskSPIFFE, ExpectedClientSPIFFE: readerID, TenantID: principal.TenantID, Roots: roots, Credential: riskReaderCert})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(riskReader.CloseIdleConnections)
	base := metricsIssueSource{source: source, policy: policy, approvalRef: approvalID, riskRevision: revision, validUntil: until}
	auth, err := issuer.NewReviewBoundAuthority(base, approvalReader, riskReader, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	ledger, err := postgres.NewPermitIssuerLedger(issuerStore)
	if err != nil {
		t.Fatal(err)
	}
	service, err := issuer.New(issuer.Config{IssuerIdentity: "spiffe://platform.example/ns/engageguard/sa/permit-issuer", MaxTTL: 3 * time.Minute, Now: time.Now}, auth, ledger)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = service.Issue(ctx, resolved); !errors.Is(err, issuer.ErrDenied) {
		t.Fatalf("pending approval issued Permit: %v", err)
	}
	decision := struct {
		OperationID      string          `json:"operation_id"`
		ApprovalID       string          `json:"approval_id"`
		DecisionID       string          `json:"decision_id"`
		Outcome          approval.Status `json:"outcome"`
		ExpectedRevision uint64          `json:"expected_revision"`
	}{operation, approvalID, "isolated-metrics-approve", approval.Approved, 1}
	if front != nil {
		post(front.reviewClient(true), front.reviewOrigin, "/internal/v1/approvals:decide", decision, http.StatusUnauthorized)
		post(front.reviewClient(false), front.reviewOrigin, "/internal/v1/approvals:decide", decision, http.StatusOK)
		t.Logf("GUARD_LITERAL_REVIEWER_APPROVAL_PASS operation=%s wrong_actor=denied", operation)
	} else {
		post(clientFor(unauthorizedSPIFFE), reviewServer.URL, "/internal/v1/approvals:decide", decision, http.StatusForbidden)
		post(clientFor(reviewerSPIFFE), reviewServer.URL, "/internal/v1/approvals:decide", decision, http.StatusOK)
	}
	approved, err := approvalReader.GetEffectiveApproved(ctx, binding, approvalID)
	if err != nil || approved.Reviewer != reviewer.ActorID || approved.Revision != 2 {
		t.Fatalf("approval read-back: %v", err)
	}
	if afterApproval != nil {
		afterApproval()
	}
	var permitID, attemptID string
	if front != nil {
		permitID, attemptID = front.claim(LocalMetricsPin{Tenant: principal.TenantID, Operation: operation, ActionHash: hash, ApprovalRef: approvalID, RiskRevision: revision, ValidUntil: until}, riskOrigin, riskReaderCert, ca)
		dispatch, e := preflightStore.GetResolvedDispatchStateByPermit(ctx, permitID, resolved)
		if e != nil || dispatch.AttemptID != attemptID || dispatch.OperationID != operation || dispatch.ActionHash != hash || dispatch.State != "DISPATCHING" {
			t.Fatalf("literal claim independent read state=%s exact_ids=%t error=%v", dispatch.State, dispatch.AttemptID == attemptID && dispatch.OperationID == operation && dispatch.ActionHash == hash, e)
		}
	} else {
		permit, err := service.Issue(ctx, resolved)
		if err != nil {
			t.Fatalf("exact same-Run Permit issue: %v", err)
		}
		if permit.Draft.Values().RunID != resolved.RunID || permit.Draft.Values().ActionHash != hash {
			t.Fatal("wrong issuance binding")
		}
		replay, err := service.Issue(ctx, resolved)
		if err != nil || replay.PermitID != permit.PermitID {
			t.Fatalf("issuer replay: %v", err)
		}
		bad := resolved
		bad.ResourceRef = "service:other"
		if _, err = claimStore.ClaimResolvedActionIntent(ctx, permit.PermitID, bad); !errors.Is(err, postgres.ErrPermitMismatch) {
			t.Fatalf("wrong target claim: %v", err)
		}
		intent, err := claimStore.ClaimResolvedActionIntent(ctx, permit.PermitID, resolved)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = claimStore.ClaimResolvedActionIntent(ctx, permit.PermitID, resolved); !errors.Is(err, postgres.ErrPermitAlreadyClaimed) {
			t.Fatalf("duplicate claim: %v", err)
		}

		permitID, attemptID = permit.PermitID, intent.AttemptID
	}

	const executorID = "spiffe://platform.example/ns/engageguard/sa/metrics-executor"
	executorCert := newTestTLSLeaf(t, ca, caSigner, true, executorID)
	wrongCert := newTestTLSLeaf(t, ca, caSigner, true, executorID)
	executorRoot := ca
	var actualRegistry executorpep.CredentialAuthority
	formalRegistry := os.Getenv("GUARD_COMPOSED_FORMAL_REVIEWER") == "1"
	syncDir := os.Getenv("GUARD_COMPOSED_SYNC_DIR")
	if formalRegistry {
		// Certificates and lifecycle record are provisioned by the
		// independent local ACP operator fixture, not synthesized by PEP.
		rootPEM, err := os.ReadFile(filepath.Join(syncDir, "formal-executor-ca.pem"))
		if err != nil {
			t.Fatal(err)
		}
		block, rest := pem.Decode(rootPEM)
		if block == nil || len(bytes.TrimSpace(rest)) != 0 {
			t.Fatal("invalid executor root")
		}
		executorRoot, err = x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		executorCert, err = tls.LoadX509KeyPair(filepath.Join(syncDir, "formal-executor.pem"), filepath.Join(syncDir, "formal-executor.key"))
		if err != nil {
			t.Fatal(err)
		}
		wrongCert, err = tls.LoadX509KeyPair(filepath.Join(syncDir, "formal-wrong-executor.pem"), filepath.Join(syncDir, "formal-wrong-executor.key"))
		if err != nil {
			t.Fatal(err)
		}
		acpCA, err := os.ReadFile(os.Getenv("GUARD_COMPOSED_ACP_ROOTS"))
		if err != nil {
			t.Fatal(err)
		}
		acpRoots := x509.NewCertPool()
		if !acpRoots.AppendCertsFromPEM(acpCA) {
			t.Fatal("ACP credential registry root missing")
		}
		acpCert, err := tls.LoadX509KeyPair(os.Getenv("GUARD_COMPOSED_ACP_CERT"), os.Getenv("GUARD_COMPOSED_ACP_KEY"))
		if err != nil {
			t.Fatal(err)
		}
		client, err := NewExecutorCredentialClient(os.Getenv("GUARD_COMPOSED_ACP_ORIGIN"), os.Getenv("GUARD_COMPOSED_ACP_PEER"), principal.TenantID, acpRoots, acpCert)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(client.CloseIdleConnections)
		actualRegistry = client
	}
	scope := executorpep.CredentialScope{Credential: executorpep.ExecutorCredential{SPIFFEID: executorID, LeafSHA256: sha256.Sum256(executorCert.Certificate[0]), TrustRootSHA256: sha256.Sum256(executorRoot.Raw)}, TenantID: principal.TenantID, Audience: resolved.Audience, ToolBindingDigest: resolved.ToolBindingDigest}
	registry := &fixtureMetricsCredentialRegistry{scope: scope, active: true, revision: 1}
	var credentialAuthority executorpep.CredentialAuthority = registry
	if formalRegistry {
		credentialAuthority = actualRegistry
	}
	preflight, err := postgres.NewApprovalBoundPreEffectLedger(preflightStore)
	if err != nil {
		t.Fatal(err)
	}
	live, err := executorpep.NewIssuerLiveAuthority(auth)
	if err != nil {
		t.Fatal(err)
	}
	gate, err := executorpep.NewResolvedGate(executorpep.ResolvedBinding{Binding: executorpep.Binding{ExecutorSPIFFEID: executorID, TenantID: principal.TenantID, Audience: resolved.Audience, ClientRoot: executorRoot}, ToolBindingDigest: resolved.ToolBindingDigest}, preflight, live, credentialAuthority)
	if err != nil {
		t.Fatal(err)
	}
	// This is a disposable, operator-pinned read-only fixture. The PEP is a
	// necessary gate, not a general dispatch interface. Only one exact query
	// against the isolated numeric-loopback Prometheus may follow it.
	promOrigin := policy.PromOrigin
	receiptPath := localMetricsReceiptFixturePath(t)
	providerPublic, providerKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	attempt := provider.Attempt{ProviderID: "isolated-prometheus-read", TenantID: principal.TenantID, OperationID: operation, PermitID: permitID, AttemptID: attemptID, ActionHash: hash}
	attempt.IdempotencyKey = provider.ExpectedIdempotencyKey(attempt)
	knownMode := f.Result.Role != ""
	metricsScope := provider.LocalMetricsScope{Attempt: attempt, Origin: promOrigin}
	var effectMu sync.Mutex
	executorRoots := x509.NewCertPool()
	executorRoots.AddCert(executorRoot)
	gateServer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The actual known-mode provider checks the same resolved PEP
		// both before reservation and immediately before the read. Do
		// not add a redundant third full live check in this fixture
		// wrapper; the ordinary probe and historical lane still use it.
		if knownMode && r.URL.Path == "/execute" {
			effectMu.Lock()
			defer effectMu.Unlock()
			start := time.Now()
			if err := provider.ExecuteLocalMetricsReadOnce(r.Context(), metricsScope, receiptPath, providerKey, gate, r.TLS, resolved); err != nil {
				t.Logf("actual local metrics read denied after %s: %v", time.Since(start), err)
				w.WriteHeader(http.StatusConflict)
				return
			}
			t.Logf("actual local metrics read ACK after %s", time.Since(start))
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if err := gate.Check(r.Context(), r.TLS, permitID, attemptID, resolved); err != nil {
			t.Logf("pre-effect gate denied: %v", err)
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if r.URL.Path != "/execute" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		effectMu.Lock()
		defer effectMu.Unlock()
		// Never perform a second read for this attempt. If the receipt is
		// missing after a failed execution, fail closed and reconcile.
		if _, err := os.Lstat(receiptPath); !os.IsNotExist(err) {
			w.WriteHeader(http.StatusConflict)
			return
		}
		// Pin the attempt before issuing a read. A partial file is uncertain and
		// cannot be mistaken for a successful receipt or a retry authorization.
		file, err := os.OpenFile(receiptPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			w.WriteHeader(http.StatusConflict)
			return
		}
		defer file.Close()
		observed, err := collectFixtureMetrics(r.Context(), promOrigin, attempt)
		if err != nil {
			t.Logf("actual metrics read: %v", err)
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		body, err := json.Marshal(observed)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		signed, err := json.Marshal(signedFixtureMetricReceipt{Payload: body, Signature: ed25519.Sign(providerKey, body)})
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		if _, err = file.Write(signed); err != nil || file.Sync() != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		if err = file.Close(); err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		// Lost ACK after the independently signed read result is preserved.
		panic(http.ErrAbortHandler)
	}))
	gateServer.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: executorRoots, Certificates: []tls.Certificate{newTestTLSLeaf(t, ca, caSigner, false, "")}}
	gateServer.StartTLS()
	t.Cleanup(gateServer.Close)
	executorTimeout := 20 * time.Second
	if knownMode {
		executorTimeout = 35 * time.Second // bounded transport wait; does not extend Permit or evidence
	}
	executorClient := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, Certificates: []tls.Certificate{executorCert}}}, Timeout: executorTimeout}
	t.Cleanup(executorClient.CloseIdleConnections)
	wrongClient := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, Certificates: []tls.Certificate{wrongCert}}}, Timeout: 20 * time.Second}
	t.Cleanup(wrongClient.CloseIdleConnections)
	post(wrongClient, gateServer.URL, "/", struct{}{}, http.StatusForbidden) // same identity, different leaf
	if !knownMode {
		// In the positive lane the actual provider itself must pass the
		// same two PEP checks; a third successful probe is redundant.
		post(executorClient, gateServer.URL, "/", struct{}{}, http.StatusNoContent)
	}
	if !formalRegistry {
		registry.mu.Lock()
		registry.active = false
		registry.revision++
		registry.mu.Unlock()
		post(executorClient, gateServer.URL, "/", struct{}{}, http.StatusForbidden)
		registry.mu.Lock()
		registry.active = true
		registry.revision++
		registry.mu.Unlock()
	}
	var knownStore *postgres.KnownReadResultStore
	var knownFact postgres.KnownReadResult
	if knownMode {
		if literal != nil {
			literal.execute(t, ctx, literalGuardExecutionSpec{
				pin:        LocalMetricsPin{Tenant: principal.TenantID, Operation: operation, ActionHash: hash, ApprovalRef: approvalID, RiskRevision: revision, ValidUntil: until},
				riskOrigin: riskOrigin, riskCert: riskReaderCert, riskRoot: ca, executorRoot: executorRoot, executorSPIFFE: executorID,
				executorCert: executorCert, wrongCert: wrongCert, providerPublic: providerPublic, providerKey: providerKey, promOrigin: promOrigin,
				receiptPath: receiptPath, permitID: permitID, attemptID: attemptID,
			})
		} else {
			post(executorClient, gateServer.URL, "/execute", struct{}{}, http.StatusNoContent)
			post(executorClient, gateServer.URL, "/execute", struct{}{}, http.StatusConflict)
		}
		verified, err := provider.NewLocalMetricsReceiptVerifier(metricsScope, providerPublic)
		if err != nil {
			t.Fatal(err)
		}
		restricted, err := postgres.NewWithTrustedSchema(pool(f.Result), cfg.Schema)
		if err != nil {
			t.Fatal(err)
		}
		knownStore, err = postgres.NewKnownReadResultStore(restricted, f.Result.Role, f.ResultPin, verified)
		if err != nil {
			t.Fatal(err)
		}
		inspector := provider.LocalMetricsReceiptInspector{Path: receiptPath}
		knownFact, err = knownStore.Complete(ctx, attempt, inspector)
		if err != nil {
			t.Fatalf("known read commit: %v", err)
		}
		replay, err := knownStore.Complete(ctx, attempt, inspector)
		if err != nil || replay.EvidenceDigest != knownFact.EvidenceDigest || !replay.RecordedAt.Equal(knownFact.RecordedAt) {
			t.Fatalf("known read replay: %v", err)
		}
		got, err := knownStore.Read(ctx, attempt)
		if err != nil || got.EvidenceDigest != knownFact.EvidenceDigest {
			t.Fatalf("known read independent read: %v", err)
		}
		post(executorClient, gateServer.URL, "/", struct{}{}, http.StatusForbidden)
		publish(NewLocalKnownReadResultHandler(runtimeSPIFFE, runtimeCA, attempt, resolved, knownStore, verified, auth))
		bridge := os.Getenv("GUARD_COMPOSED_RUNTIME_BRIDGE_DIR")
		if !filepath.IsAbs(bridge) {
			t.Fatal("required Runtime result bridge")
		}
		tmp := filepath.Join(bridge, "guard-known-read-ready.tmp")
		if err = os.WriteFile(tmp, []byte(operation), 0600); err != nil {
			t.Fatal(err)
		}
		if err = os.Rename(tmp, filepath.Join(bridge, "guard-known-read-ready")); err != nil {
			t.Fatal(err)
		}
		marker := filepath.Join(bridge, "runtime-known-read-committed")
		for ctx.Err() == nil {
			b, e := os.ReadFile(marker)
			if e == nil {
				if string(b) != operation {
					t.Fatal("wrong Runtime result reference")
				}
				break
			}
			if !os.IsNotExist(e) {
				t.Fatal(e)
			}
			time.Sleep(50 * time.Millisecond)
		}
		if ctx.Err() != nil {
			t.Fatal("Runtime did not commit known read")
		}
		t.Logf("GUARD_KNOWN_READ_RESULT_PASS run=%s operation=%s attempt=%s evidence=%s normal_ack=true durable_success=true provider_reads=1", resolved.RunID, operation, attempt.AttemptID, knownFact.EvidenceDigest)
	} else {
		// Real mTLS request. No positive HTTP response is received: the fixture
		// deliberately drops its ACK only after the actual query receipt is fsynced.
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, gateServer.URL+"/execute", strings.NewReader("{}"))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := executorClient.Do(req)
		if err == nil {
			resp.Body.Close()
			t.Fatalf("expected lost result ACK, got %d", resp.StatusCode)
		}
		if _, err = os.Stat(receiptPath); err != nil {
			t.Fatal("lost ACK before provider receipt")
		}
		// Repeated transport request must not execute the provider read again.
		post(executorClient, gateServer.URL, "/execute", struct{}{}, http.StatusConflict)
	}
	if formalRegistry {
		tmp := filepath.Join(syncDir, "formal-executor-revoke.tmp")
		if err := os.WriteFile(tmp, []byte(operation), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tmp, filepath.Join(syncDir, "formal-executor-revoke")); err != nil {
			t.Fatal(err)
		}
		if string(waitFormalReviewerMarker(t, ctx, filepath.Join(syncDir, "formal-executor-revoked"))) != operation {
			t.Fatal("wrong executor revocation receipt")
		}
		if _, err := actualRegistry.ReadCurrentCredential(ctx, scope); !errors.Is(err, executorpep.ErrLiveDenied) {
			t.Fatalf("actual operator credential revocation not observed: %v", err)
		}
		post(executorClient, gateServer.URL, "/", struct{}{}, http.StatusForbidden)
		t.Logf("GUARD_REAL_LOCAL_EXECUTOR_REGISTRY_PASS operation=%s actual_mtls=true wrong_leaf_denied=true owner_revoke_denied=true", operation)
	}
	revoke := riskauthority.RevokeRequest{SchemaVersion: riskauthority.RevokeRequestSchemaV1, TenantID: principal.TenantID, DecisionID: riskID, ExpectedRevision: revision, ReasonDigest: hex.EncodeToString(evidenceDigest[:])}
	post(clientFor(tenantPrefix+riskauthority.RoleRiskRevoker), riskOrigin, riskauthority.RevokePath, revoke, http.StatusOK)
	post(executorClient, gateServer.URL, "/", struct{}{}, http.StatusForbidden)
	if knownMode {
		// The Run is already SUCCEEDED: the composed Runtime authority
		// terminates the request before the risk layer is consulted.
		// Independently verify the actual risk revocation, then insist
		// specifically on terminal authority denial and an empty Permit.
		riskBinding := issuer.ReviewBinding{TenantID: principal.TenantID, OperationID: operation, ActionHash: hash, PolicyVersion: resolved.PolicyVersion}
		if _, err = riskReader.ReadCurrentRisk(ctx, riskBinding, revision); !errors.Is(err, issuer.ErrDenied) {
			t.Fatalf("terminal risk source not independently revoked: %v", err)
		}
		reissued, issueErr := service.Issue(ctx, resolved)
		if reissued.PermitID != "" || !errors.Is(issueErr, ErrForbidden) {
			t.Fatalf("terminal Run did not deny Permit replay: %v", issueErr)
		}
		t.Log("GUARD_TERMINAL_RISK_AND_RUNTIME_DENIAL_PASS independent_risk_denied=true original_run_denied=true permit_empty=true")
	} else if _, err = service.Issue(ctx, resolved); !errors.Is(err, issuer.ErrDenied) {
		t.Fatalf("risk-revoked Permit replay: %v", err)
	}
	if knownMode {
		got, err := knownStore.Read(ctx, attempt)
		if err != nil || got.EvidenceDigest != knownFact.EvidenceDigest {
			t.Fatalf("revocation erased actual historical read: %v", err)
		}
		if _, err = claimStore.ClaimResolvedActionIntent(ctx, permitID, resolved); !errors.Is(err, postgres.ErrPermitAlreadyClaimed) {
			t.Fatalf("terminal allowed redispatch: %v", err)
		}
		t.Logf("GUARD_SAME_RUN_METRICS_PERMIT_PASS run=%s operation=%s permit=%s attempt=%s approval=postgres_mtls risk=signed_postgres_mtls claim=once gate=mtls revoked=denied actual_local_registry=%t read_only=true production=false", resolved.RunID, operation, permitID, attemptID, formalRegistry)
		return
	}
	reconcileStore, err := postgres.NewWithTrustedSchema(pool(f.Reconcile), cfg.Schema)
	if err != nil {
		t.Fatal(err)
	}
	state, err := reconcileStore.MarkDispatchUnknown(ctx, principal.TenantID, operation, attemptID, "ACK_LOST")
	if err != nil || state.State != "UNKNOWN" {
		t.Fatalf("mark true ACK loss: %v", err)
	}
	inspector := fixtureMetricInspector{path: receiptPath}
	evidenceVerifier := fixtureMetricVerifier{publicKey: providerPublic, origin: promOrigin}
	observation, err := reconcileStore.ReconcileProvider(ctx, attempt, inspector, evidenceVerifier)
	if err != nil || observation.Resolution != provider.ResolutionEffectObserved {
		t.Fatalf("reconcile exact signed metrics result: %v", err)
	}
	replayedObs, err := reconcileStore.ReconcileProvider(ctx, attempt, inspector, evidenceVerifier)
	if err != nil || replayedObs.ObservationID != observation.ObservationID {
		t.Fatalf("reconciliation replay: %v", err)
	}
	// Verify read-back does not depend on the provider responder's memory.
	stored, err := reconcileStore.ListProviderObservations(ctx, principal.TenantID, operation, attemptID)
	if err != nil || len(stored) != 1 || stored[0].ObservationID != observation.ObservationID {
		t.Fatalf("durable observation read-back: %v", err)
	}
	// A changed provider receipt with a fresh outer digest is still rejected
	// by the independently pinned signing key.
	tampered := observation.Observation
	tampered.Evidence = bytes.Clone(tampered.Evidence)
	var signed signedFixtureMetricReceipt
	if json.Unmarshal(tampered.Evidence, &signed) != nil {
		t.Fatal("bad fixture receipt")
	}
	signed.Payload[0] ^= 1
	tampered.Evidence, _ = json.Marshal(signed)
	changed := sha256.Sum256(tampered.Evidence)
	tampered.EvidenceDigest = hex.EncodeToString(changed[:])
	if evidenceVerifier.Verify(ctx, attempt, tampered) == nil {
		t.Fatal("tampered provider evidence accepted")
	}
	state, err = reconcileStore.GetDispatchState(ctx, principal.TenantID, operation, attemptID)
	if err != nil || state.State != "UNKNOWN" || state.Reason != "ACK_LOST" {
		t.Fatal("historical observation incorrectly became terminal authorization")
	}
	if _, err = claimStore.ClaimResolvedActionIntent(ctx, permitID, resolved); !errors.Is(err, postgres.ErrPermitAlreadyClaimed) {
		t.Fatalf("reconcile allowed redispatch: %v", err)
	}
	t.Logf("GUARD_SAME_RUN_METRICS_READ_RECONCILED run=%s operation=%s attempt=%s observation=%s result=EFFECT_OBSERVED ledger=UNKNOWN ack_lost=true provider_reads=1 result_published=false", resolved.RunID, operation, attemptID, observation.ObservationID)
	t.Logf("GUARD_SAME_RUN_METRICS_PERMIT_PASS run=%s operation=%s permit=%s attempt=%s approval=postgres_mtls risk=signed_postgres_mtls claim=once gate=mtls revoked=denied actual_local_registry=%t read_only=true production=false", resolved.RunID, operation, permitID, attemptID, formalRegistry)
}

// Go's nested testing.TempDir is created with mode 0777 before umask.
// An attempt journal needs a private, owner-only parent independent of umask.
func localMetricsReceiptFixturePath(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp(t.TempDir(), "private-attempt-")
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Join(dir, "metrics-receipt.json")
}

func TestLocalMetricsReceiptFixturePrivateDirectory(t *testing.T) {
	path := localMetricsReceiptFixturePath(t)
	info, err := os.Stat(filepath.Dir(path))
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		t.Fatal("attempt journal parent must be owner-only (0700)")
	}
}
