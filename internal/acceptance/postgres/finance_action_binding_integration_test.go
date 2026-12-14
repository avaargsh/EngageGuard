package postgres

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/avaargsh/EngageGuard/internal/action"
	"github.com/avaargsh/EngageGuard/internal/approval"
	"github.com/avaargsh/EngageGuard/internal/issuer"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

// The finance action below is a contract fixture, not an enrolled capability
// or an external finance signer. Exercise Guard's real issuer, approval
// ledger and resolved pre-effect read without dispatching a business query.
func TestFinanceReadPermitBindsExactArgumentsAndCurrentApproval(t *testing.T) {
	store, db := integrationStore(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	type financeScope struct {
		Project           string `json:"project_id"`
		TemporalExecution string `json:"temporal_execution_id"`
		RuntimeAttempt    string `json:"runtime_attempt_id"`
		SQLDigest         string `json:"sql_digest"`
		RuntimeOperation  string `json:"runtime_operation_id"`
		PlanDigest        string `json:"plan_digest"`
		Role              string `json:"execution_role"`
	}
	encode := func(v any) []byte {
		t.Helper()
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	type financeCheck struct {
		financeScope
		Tenant  string
		RunID   string
		Subject string
	}
	type financeBootstrap struct {
		financeCheck
		CA                []byte
		ServerCertificate []byte
		ServerKey         []byte
	}
	var bootstrap financeBootstrap
	scope := financeScope{"finance-project", "d84c105f-d2e8-48a0-ae59-681b5308e1ef", "finance-attempt", "sha256:" + strings.Repeat("c", 64), "finance-runtime-operation", "sha256:" + strings.Repeat("e", 64), "analytics_ro"}
	const capability, version, resource = "finance.query.read", "1.0.0", "finance-semantic"
	tenant, runID, subject := "tenant-a", "finance-run", "finance-analyst"
	bridge := os.Getenv("GUARD_FINANCE_ACCEPTANCE_PIPE") == "1"
	dec := json.NewDecoder(os.Stdin)
	enc := json.NewEncoder(os.Stdout)
	if bridge {
		if err := dec.Decode(&bootstrap); err != nil {
			t.Fatal(err)
		}
		scope, tenant, runID, subject = bootstrap.financeScope, bootstrap.Tenant, bootstrap.RunID, bootstrap.Subject
		if tenant == "" || runID == "" || subject == "" || scope.Project == "" || scope.TemporalExecution == "" ||
			scope.RuntimeAttempt == "" || scope.RuntimeOperation == "" || scope.SQLDigest == "" || scope.PlanDigest == "" || scope.Role == "" {
			t.Fatal("incomplete finance acceptance binding")
		}
	}
	submission := action.ActionSubmission{
		SchemaVersion: "action-submission.v1", RunID: runID, DecisionID: "finance-decision",
		PlanID: "finance-plan", PlanHash: strings.Repeat("f", 64), StepID: "finance-step",
		ResourceRef: resource, Arguments: encode(scope),
	}
	submission.Capability.ID, submission.Capability.Version = capability, version
	op, created, err := store.Accept(ctx, tenant, "finance-read-contract-fixture", encode(submission))
	if err != nil || !created {
		t.Fatalf("accept: created=%t err=%v", created, err)
	}
	if op.OperationID == scope.RuntimeOperation {
		t.Fatal("Guard and Runtime must retain separate operation identities")
	}
	resolved := action.ActionRequest{
		SchemaVersion: "action-request.v1", TenantID: tenant, SubjectID: subject, ActorID: "finance-actor",
		WorkloadID: "finance-worker", AgentID: "finance-agent", RunID: submission.RunID, DecisionID: submission.DecisionID,
		PlanID: submission.PlanID, PlanHash: submission.PlanHash, StepID: submission.StepID, OperationID: op.OperationID,
		Capability:  action.ActionCapabilityRef{ID: capability, Version: version, ContractSHA256: strings.Repeat("a", 64)},
		ResourceRef: resource, Arguments: encode(scope), ToolBindingDigest: strings.Repeat("b", 64),
		PolicyVersion: "finance-policy-1", Audience: "finance-worker",
	}
	hash, err := action.ActionHash(resolved)
	if err != nil {
		t.Fatal(err)
	}
	writer, err := approval.NewPostgres(db, store.trustedSchema)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := pgx.ParseConfig(os.Getenv("GUARD_PG_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	freshDB := stdlib.OpenDB(*cfg)
	defer freshDB.Close()
	reader, err := approval.NewPostgres(freshDB, store.trustedSchema)
	if err != nil {
		t.Fatal(err)
	}
	ledger, err := NewPermitIssuerLedger(store)
	if err != nil {
		t.Fatal(err)
	}
	strict, err := NewApprovalBoundPreEffectLedger(store)
	if err != nil {
		t.Fatal(err)
	}
	const reviewID, riskRevision = "finance-approval", "finance-risk-1"
	expires := time.Now().UTC().Add(time.Minute).Truncate(time.Microsecond)
	base := &permitTestAuthority{result: issuer.Authorization{
		TenantID: tenant, RunID: resolved.RunID, RuntimeAttemptID: scope.RuntimeAttempt, TurnID: "finance-turn",
		ApprovalRef: reviewID, RiskRevision: riskRevision, DecisionID: resolved.DecisionID, PlanID: resolved.PlanID,
		PlanHash: resolved.PlanHash, StepID: resolved.StepID, CapabilityID: capability, CapabilityVersion: version,
		CapabilityContractSHA256: resolved.Capability.ContractSHA256, ActionHash: hash,
		ToolBindingDigest: resolved.ToolBindingDigest, PolicyVersion: resolved.PolicyVersion, Audience: resolved.Audience,
		ValidUntil: expires,
	}}
	binding := approval.Binding{TenantID: tenant, OperationID: op.OperationID, ActionHash: hash, PolicyVersion: resolved.PolicyVersion}
	risk := &lifecycleRiskSource{evidence: issuer.RiskEvidence{
		Binding: issuer.ReviewBinding(binding), DecisionID: "11111111-1111-4111-8111-111111111111",
		Revision: riskRevision, PolicyDigest: strings.Repeat("c", 64), EvidenceDigest: strings.Repeat("d", 64),
		RevocationEpoch: 1, Status: issuer.RiskAllowed, IssuedAt: time.Now().UTC().Add(-time.Second),
		ValidUntil: expires,
	}}
	authority, err := issuer.NewReviewBoundAuthority(base, reader, risk, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	svc, err := issuer.New(issuer.Config{IssuerIdentity: "spiffe://platform.example/ns/guard/sa/issuer", MaxTTL: time.Minute, Now: time.Now}, authority, ledger)
	if err != nil {
		t.Fatal(err)
	}
	requireIssueDenied := func(t *testing.T, req action.ActionRequest) {
		t.Helper()
		if p, err := svc.Issue(ctx, req); !errors.Is(err, issuer.ErrDenied) || p != (issuer.ScopedPermit{}) {
			t.Fatalf("wanted denied issuance, got %v", err)
		}
	}
	requireIssueDenied(t, resolved)
	pending, err := writer.Create(ctx, binding, reviewID, "finance-requester", expires)
	if err != nil {
		t.Fatal(err)
	}
	approved, err := writer.Ledger().Decide(ctx, approval.Decision{
		ID: "finance-approved", ApprovalID: reviewID, Binding: binding, Reviewer: "finance-reviewer", Outcome: approval.Approved,
	}, pending.Revision)
	if err != nil {
		t.Fatal(err)
	}
	permit, err := svc.Issue(ctx, resolved)
	if err != nil {
		t.Fatal(err)
	}
	live, err := authority.VerifyIssue(ctx, resolved)
	if err != nil {
		t.Fatal(err)
	}
	intent, err := store.ClaimResolvedActionIntent(ctx, permit.PermitID, resolved)
	if err != nil {
		t.Fatal(err)
	}
	preEffectAt := func(checkCtx context.Context, req action.ActionRequest) error {
		return strict.InspectResolvedPreEffectAuthority(checkCtx, permit.PermitID, intent.AttemptID, req, live)
	}
	preEffect := func(req action.ActionRequest) error { return preEffectAt(ctx, req) }
	if err := preEffect(resolved); err != nil {
		t.Fatalf("exact live context: %v", err)
	}
	revoke := func() {
		// Keep the captured positive authority and previously claimed Permit.
		// The strict read must use live PostgreSQL approval, not this stale value.
		if _, err := writer.Ledger().Revoke(ctx, approval.Revocation{
			ID: "finance-revocation", ApprovalID: reviewID, Binding: binding, Actor: "finance-reviewer",
		}, approved.Revision); err != nil {
			t.Fatal(err)
		}
	}
	if bridge {
		ca, err := x509.ParseCertificate(bootstrap.CA)
		if err != nil || !ca.IsCA {
			t.Fatal("invalid acceptance CA")
		}
		key, err := x509.ParsePKCS8PrivateKey(bootstrap.ServerKey)
		if err != nil {
			t.Fatal(err)
		}
		roots := x509.NewCertPool()
		roots.AddCert(ca)
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		server := &http.Server{
			ReadHeaderTimeout: time.Second, ReadTimeout: 2 * time.Second, WriteTimeout: 2 * time.Second,
			TLSConfig: &tls.Config{
				MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
				ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots,
				Certificates: []tls.Certificate{{Certificate: [][]byte{bootstrap.ServerCertificate}, PrivateKey: key}},
				VerifyConnection: func(state tls.ConnectionState) error {
					if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 {
						return errors.New("acceptance client certificate required")
					}
					leaf := state.PeerCertificates[0]
					if leaf.IsCA || len(leaf.URIs) != 1 || leaf.URIs[0].String() != "spiffe://finance.test/ns/data-agent/sa/permit-issuer" {
						return errors.New("wrong acceptance client identity")
					}
					return nil
				},
			},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.URL.Path != "/acceptance/finance/current" || r.URL.RawQuery != "" {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				input := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10))
				input.DisallowUnknownFields()
				var requested financeCheck
				if err := input.Decode(&requested); err != nil || input.Decode(new(any)) != io.EOF {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				if requested.Tenant != tenant || requested.RunID != runID || requested.Subject != subject {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				// Keep Guard's own operation ID; the request carries Runtime's
				// operation and is compared to the immutable reviewed arguments.
				req := resolved
				req.Arguments, _ = json.Marshal(requested.financeScope)
				switch err := preEffectAt(r.Context(), req); {
				case err == nil:
					w.WriteHeader(http.StatusNoContent)
				case errors.Is(err, ErrPreEffectBlocked):
					w.WriteHeader(http.StatusForbidden)
				default:
					w.WriteHeader(http.StatusServiceUnavailable)
				}
			}),
		}
		served := make(chan error, 1)
		go func() { served <- server.ServeTLS(listener, "", "") }()
		defer func() {
			_ = server.Close()
			if err := <-served; !errors.Is(err, http.ErrServerClosed) {
				t.Errorf("acceptance HTTPS server: %v", err)
			}
		}()
		if err := enc.Encode("https://" + listener.Addr().String()); err != nil {
			t.Fatal(err)
		}
		for {
			var command string
			if err := dec.Decode(&command); err != nil {
				t.Fatal(err)
			}
			switch command {
			case "revoke":
				revoke()
				if err := enc.Encode(true); err != nil {
					t.Fatal(err)
				}
			case "done":
				return
			default:
				t.Fatal("invalid acceptance pipe command")
			}
		}
	}
	for name, change := range map[string]func(*financeScope){
		"sql_digest":         func(s *financeScope) { s.SQLDigest = "sha256:" + strings.Repeat("d", 64) },
		"temporal_execution": func(s *financeScope) { s.TemporalExecution = "a14c105f-d2e8-48a0-ae59-681b5308e1ef" },
		"runtime_attempt":    func(s *financeScope) { s.RuntimeAttempt = "other-attempt" },
		"runtime_operation":  func(s *financeScope) { s.RuntimeOperation = "another-runtime-operation" },
		"project":            func(s *financeScope) { s.Project = "other-project" },
		"execution_role":     func(s *financeScope) { s.Role = "other_readonly" },
	} {
		t.Run(name, func(t *testing.T) {
			other := scope
			change(&other)
			req := resolved
			req.Arguments = encode(other)
			changedHash, err := action.ActionHash(req)
			if err != nil || changedHash == hash {
				t.Fatalf("fixture must change the hash of a valid resolved action: %v", err)
			}
			requireIssueDenied(t, req)
			if err := preEffect(req); !errors.Is(err, ErrPreEffectBlocked) {
				t.Fatalf("changed finance scope passed pre-effect: %v", err)
			}
		})
	}
	revoke()
	requireIssueDenied(t, resolved)
	if err := preEffect(resolved); !errors.Is(err, ErrPreEffectBlocked) {
		t.Fatalf("revoked approval passed pre-effect: %v", err)
	}
	var permits, intents int
	var permitRevoked bool
	if err := db.QueryRowContext(ctx, `SELECT
		(SELECT count(*) FROM guard_permits),
		(SELECT count(*) FROM guard_operation_intents),
		(SELECT revoked_at IS NOT NULL FROM guard_permits WHERE permit_id=$1::uuid)`, permit.PermitID).Scan(&permits, &intents, &permitRevoked); err != nil {
		t.Fatal(err)
	}
	if permits != 1 || intents != 1 || permitRevoked {
		t.Fatalf("unexpected durable state: permits=%d intents=%d permit_revoked=%v", permits, intents, permitRevoked)
	}
}
