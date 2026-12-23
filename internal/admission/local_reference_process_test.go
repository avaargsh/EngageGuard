package admission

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
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/avaargsh/EngageGuard/internal/action"
	"github.com/avaargsh/EngageGuard/internal/approval"
	"github.com/avaargsh/EngageGuard/internal/provider"
	"github.com/avaargsh/EngageGuard/internal/riskauthority"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

// This exercises the literal local-reference executable, a real restricted
// v21 PostgreSQL profile, and actual distinct mTLS sockets. The independent
// upstream protocol authorities remain controlled peers in this test; the
// source-pinned multi-repository acceptance verifies their real implementations.
func TestLocalReferenceFrontendProcess(t *testing.T) {
	bin := os.Getenv("GUARD_LOCAL_REFERENCE_BIN")
	if !filepath.IsAbs(bin) {
		t.Skip("literal local-reference binary required")
	}
	t.Setenv("GUARD_EXTERNAL_KNOWN_READ", "1")
	wr, rd, admin, wc, rc, catalogPin := isolatedLiteralLocalProfile(t, bin)
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
	defer cancel()
	asDSN := func(c *pgx.ConnConfig) string {
		u := url.URL{Scheme: "postgres", User: url.UserPassword(c.User, c.Password), Host: net.JoinHostPort(c.Host, strconv.Itoa(int(c.Port))), Path: "/" + c.Database, RawQuery: "sslmode=disable"}
		return u.String()
	}
	roles := provisionMetricsPermitFixtureWithPin(t, admin, wc, asDSN, catalogPin)
	dir, err := os.MkdirTemp(t.TempDir(), "owner-private-")
	if err != nil {
		t.Fatal(err)
	}
	write := func(name string, raw []byte) string {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, raw, 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	certFiles := func(name string, cert tls.Certificate, ca *x509.Certificate) map[string]any {
		t.Helper()
		var chain []byte
		for _, der := range cert.Certificate {
			chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
		}
		key, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
		if err != nil {
			t.Fatal(err)
		}
		return map[string]any{"cert_file": write(name+".pem", chain), "key_file": write(name+".key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})), "ca_file": write(name+"-ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw}))}
	}
	// Upstream endpoints each require an independent client certificate.
	peer := func(name, id string, h http.Handler) map[string]any {
		t.Helper()
		cert, _ := safetyServerCert(t, id)
		root, err := x509.ParseCertificate(cert.Certificate[1])
		if err != nil {
			t.Fatal(err)
		}
		clientCA, key, roots := newTestTransportCA(t)
		client := newTestTLSLeaf(t, clientCA, key, true, "spiffe://platform.example/ns/guard/sa/local-"+name)
		srv := httptest.NewUnstartedServer(h)
		srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots}
		srv.StartTLS()
		t.Cleanup(srv.Close)
		f := certFiles("peer-"+name, client, root)
		f["origin"] = srv.URL
		f["peer"] = id
		return f
	}
	jsonReply := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		raw, err := json.Marshal(v)
		if err != nil {
			t.Error(err)
			w.WriteHeader(500)
			return
		}
		_, _ = w.Write(raw)
	}
	principal := acpTestPrincipal()
	run := acpTestRun()
	sub := acpTestSubmission(t)
	sub.DecisionID = "dec_" + strings.Repeat("a", 64)
	var sourceDenied atomic.Bool
	runtime := peer("runtime", safetyPeer, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if sourceDenied.Load() {
			w.WriteHeader(403)
			return
		}
		if r.Method != "GET" || r.URL.Path != "/internal/v1/runs/"+sub.RunID+"/safety" {
			w.WriteHeader(403)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		fmt.Fprintf(w, `{"schema_version":"runtime.run-safety.v1","tenant_id":"tenant-1","run_id":"%s","agent_id":"agent-1","agent_release_id":"release-1","session_id":"session-1","status":"RUNNING","breaker_state":"CLOSED","breaker_epoch":1,"breaker_version":1}`, sub.RunID)
	}))
	decision := peer("decision", guardDecisionPeer, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != decisionPlanPath {
			w.WriteHeader(403)
			return
		}
		jsonReply(w, guardStepReceipt{SchemaVersion: decisionPlanSchema, RunID: sub.RunID, RunAttemptID: runtimeGuardAttempt, TurnID: runtimeGuardTurn, DecisionID: sub.DecisionID, PlanHash: sub.PlanHash, StepID: sub.StepID, RecordSHA256: strings.Repeat("c", 64), BreakerEpoch: 1, BreakerVersion: 1, Status: "VERIFIED"})
	}))
	execution := peer("execution", runtimeGuardAuthorityPeer, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/internal/v1/guard-execution-authority/"+sub.RunID+"/"+runtimeGuardTurn {
			w.WriteHeader(403)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = io.WriteString(w, validRuntimeGuardAuthorityJSON())
	}))
	contract, binding := strings.Repeat("c", 64), strings.Repeat("a", 64)
	const subject = "original-admission-subject"
	const audience = "fixture-sre-executor"
	acpCap := peer("capability", testACPPeer, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			w.WriteHeader(403)
			return
		}
		receipt := capabilityReceiptFixture{SchemaVersion: acpCapabilitySchema, RunID: sub.RunID, AgentID: run.AgentID, AgentReleaseID: run.AgentReleaseID, SessionID: run.SessionID, CapabilityID: sub.Capability.ID, CapabilityVersion: sub.Capability.Version, ContractSHA256: contract, PolicyRevision: "policy-1", ResourceRef: sub.ResourceRef, Status: "VERIFIED"}
		switch r.URL.Path {
		case acpCapabilityPath:
		case acpBoundReviewCapabilityPath:
			receipt.SchemaVersion = acpBoundReviewCapabilitySchema
			receipt.SubjectID = subject
			receipt.ToolBindingDigest = binding
			receipt.Audience = audience
		default:
			w.WriteHeader(403)
			return
		}
		jsonReply(w, receipt)
	}))
	const reviewerActor = "local-reviewer"
	var reviewerAllowed atomic.Bool
	reviewerAllowed.Store(true)
	acpReview := peer("reviewer", "spiffe://platform.example/ns/acp/sa/reviewer", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var q acpReviewerRequest
		if !reviewerAllowed.Load() || r.URL.Path != acpReviewerPath || json.NewDecoder(r.Body).Decode(&q) != nil || q.ActorID != reviewerActor {
			w.WriteHeader(403)
			return
		}
		jsonReply(w, acpReviewerReceipt{SchemaVersion: q.SchemaVersion, TenantID: principal.TenantID, ActorID: q.ActorID, OperationID: q.OperationID, ActionHash: q.ActionHash, Permission: q.Permission, Challenge: q.Challenge, Status: "VERIFIED"})
	}))
	// Distinct incoming CA namespaces are never substituted for each other.
	reserve := func() string {
		l, e := net.Listen("tcp", "127.0.0.1:0")
		if e != nil {
			t.Fatal(e)
		}
		s := l.Addr().String()
		_ = l.Close()
		return s
	}
	listener := func(name, serverID, clientID string) (map[string]any, *http.Client) {
		t.Helper()
		s, roots := safetyServerCert(t, serverID)
		ca, key, _ := newTestTransportCA(t)
		client := newTestTLSLeaf(t, ca, key, true, clientID)
		m := certFiles("listener-"+name, s, ca)
		m["address"] = reserve()
		m["server_spiffe"] = serverID
		return m, &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, Certificates: []tls.Certificate{client}}}, Timeout: 14 * time.Second}
	}
	admissionListener, admissionClient := listener("admission", "spiffe://platform.example/ns/guard/sa/admission", runtimeSPIFFE)
	evidenceListener, evidenceClient := listener("evidence", "spiffe://platform.example/ns/guard/sa/evidence", formalIssuerPeer)
	reviewListener, reviewClient := listener("review", "spiffe://platform.example/ns/guard/sa/review", "spiffe://platform.example/reviewer/local-reviewer")
	role := func(name, role, dsn string) map[string]any {
		return map[string]any{"role": role, "dsn_file": write(name+".dsn", []byte(dsn))}
	}
	cfg := map[string]any{"schema": "guard.local-reference.v1", "tenant": principal.TenantID, "trust_domain": "platform.example", "runtime_principal": map[string]string{"subject": principal.SubjectID, "actor": principal.ActorID, "workload": principal.WorkloadID, "spiffe": runtimeSPIFFE}, "reviewer_spiffe": "spiffe://platform.example/reviewer/local-reviewer", "reviewer_actor": reviewerActor, "acp_reviewer_issuer_spiffe": formalIssuerPeer,
		"writer": role("writer", wr, asDSN(wc)), "reader": role("reader", rd, asDSN(rc)), "approval_writer": role("approval-writer", roles.ApprovalWriter.Role, roles.ApprovalWriter.DSN), "approval_reader": role("approval-reader", roles.ApprovalReader.Role, roles.ApprovalReader.DSN),
		"runtime": runtime, "decision": decision, "runtime_execution": execution, "acp_capability": acpCap, "acp_reviewer": acpReview,
		"admission": admissionListener, "review_evidence": evidenceListener, "approval": reviewListener}
	raw, _ := json.Marshal(cfg)
	cfgPath := write("config.json", raw)
	log, err := os.Create(filepath.Join(dir, "process.log"))
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, bin, "serve", cfgPath)
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait(); _ = log.Close() }()
	for deadline := time.Now().Add(15 * time.Second); ; {
		b, _ := os.ReadFile(log.Name())
		if bytes.Contains(b, []byte("GUARD_LOCAL_REFERENCE_READY")) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("literal command not ready: %s", b)
		}
		time.Sleep(75 * time.Millisecond)
	}
	post := func(client *http.Client, l map[string]any, path string, v any, key string, want int) []byte {
		t.Helper()
		var raw []byte
		var e error
		if v != nil {
			raw, e = json.Marshal(v)
		}
		if e != nil {
			t.Fatal(e)
		}
		req, e := http.NewRequestWithContext(ctx, "POST", "https://"+l["address"].(string)+path, bytes.NewReader(raw))
		if e != nil {
			t.Fatal(e)
		}
		req.Header.Set("Content-Type", "application/json")
		if key != "" {
			req.Header.Set("Idempotency-Key", key)
		}
		res, e := client.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		defer res.Body.Close()
		body, e := io.ReadAll(io.LimitReader(res.Body, 8192))
		if e != nil || res.StatusCode != want {
			t.Fatalf("%s status=%d want=%d body=%s", path, res.StatusCode, want, body)
		}
		return body
	}
	var op struct {
		OperationID string `json:"operation_id"`
	}
	if json.Unmarshal(post(admissionClient, admissionListener, "/v1/action-submissions", sub, "literal-reference-key", 201), &op) != nil || !boundReceiptOperationPattern.MatchString(op.OperationID) {
		t.Fatal("missing durable bound admission")
	}
	post(admissionClient, admissionListener, "/v1/action-submissions", sub, "literal-reference-key", 200)
	other := sub
	other.ResourceRef = "other-service"
	post(admissionClient, admissionListener, "/v1/action-submissions", other, "unsupported-scope", 403)
	resolved := action.ActionRequest{SchemaVersion: "action-request.v1", TenantID: principal.TenantID, SubjectID: subject, ActorID: principal.ActorID, WorkloadID: principal.WorkloadID, AgentID: run.AgentID, RunID: sub.RunID, DecisionID: sub.DecisionID, PlanID: sub.PlanID, PlanHash: sub.PlanHash, StepID: sub.StepID, OperationID: op.OperationID, Capability: action.ActionCapabilityRef{ID: sub.Capability.ID, Version: sub.Capability.Version, ContractSHA256: contract}, ResourceRef: sub.ResourceRef, Arguments: sub.Arguments, ToolBindingDigest: binding, PolicyVersion: "policy-1", Audience: audience}
	hash, err := action.ActionHash(resolved)
	if err != nil {
		t.Fatal(err)
	}
	expiry := time.Now().UTC().Add(2 * time.Minute).Truncate(time.Microsecond)
	ev := ReviewerActionEvidenceRequest{SchemaVersion: ReviewerActionEvidenceSchema, RequestID: "22222222-2222-4222-8222-222222222222", Challenge: strings.Repeat("d", 32), IssuerPrincipal: "issuer-1", Intent: ReviewerActionEvidenceIntent{TenantID: principal.TenantID, ProjectID: "project-1", PrincipalID: "recipient-1", ClientID: "client-1", OperationID: op.OperationID, ActionHash: hash, Permission: "approval.decide", PolicyRevision: "policy-1", Command: "issue", ExpiresAt: expiry}}
	post(evidenceClient, evidenceListener, ReviewerActionEvidencePath, ev, "", 200)
	prepare := func(h string) error {
		c := exec.CommandContext(ctx, bin, "prepare-review", cfgPath, op.OperationID, h, "local-approval", expiry.Format(time.RFC3339Nano))
		b, e := c.CombinedOutput()
		if e == nil && !bytes.Contains(b, []byte("\"status\":\"PENDING\"")) {
			t.Fatal("prepare returned wrong state")
		}
		return e
	}
	if prepare(strings.Repeat("0", 64)) == nil {
		t.Fatal("wrong action hash prepared approval")
	}
	if err := prepare(hash); err != nil {
		t.Fatal("prepare actual pending approval failed")
	}
	decisionBody := struct {
		OperationID      string          `json:"operation_id"`
		ApprovalID       string          `json:"approval_id"`
		DecisionID       string          `json:"decision_id"`
		Outcome          approval.Status `json:"outcome"`
		ExpectedRevision uint64          `json:"expected_revision"`
	}{op.OperationID, "local-approval", "local-decision", approval.Approved, 1}
	reviewerAllowed.Store(false)
	post(reviewClient, reviewListener, "/internal/v1/approvals:decide", decisionBody, "", 403)
	reviewerAllowed.Store(true)
	post(reviewClient, reviewListener, "/internal/v1/approvals:decide", decisionBody, "", 200)
	if os.Getenv("GUARD_LOCAL_REFERENCE_EXECUTION") == "1" {
		// Actual signed Risk Authority on a distinct restricted DB login.
		riskDB, _ := openComposedBoundPool(t, ctx, roles.Risk.DSN, roles.Risk.Role, "guard_bound")
		riskStore, e := riskauthority.NewPostgres(riskDB, "guard_metrics_risk")
		if e != nil {
			t.Fatal(e)
		}
		rootPub, rootKey, e := ed25519.GenerateKey(rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		evalPub, evalKey, e := ed25519.GenerateKey(rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		riskService, e := riskauthority.NewService(riskauthority.Config{TrustDomain: "platform.example", PolicyRootPublicKey: rootPub, MaxDecisionTTL: 3 * time.Minute, Now: time.Now}, riskStore)
		if e != nil {
			t.Fatal(e)
		}
		const riskPeer = "spiffe://platform.example/ns/risk-authority/sa/api"
		riskCert, riskRoots := safetyServerCert(t, riskPeer)
		riskRoot, e := x509.ParseCertificate(riskCert.Certificate[1])
		if e != nil {
			t.Fatal(e)
		}
		riskClientCA, riskClientKey, riskClientRoots := newTestTransportCA(t)
		riskServer, e := riskauthority.NewMTLSHTTPServer(reserve(), riskauthority.NewHandler(riskService), riskCert, riskClientRoots, riskPeer)
		if e != nil {
			t.Fatal(e)
		}
		riskLn, e := net.Listen("tcp", riskServer.Addr)
		if e != nil {
			t.Fatal(e)
		}
		go func() { _ = riskServer.ServeTLS(riskLn, "", "") }()
		defer riskServer.Close()
		riskListener := map[string]any{"address": riskLn.Addr().String()}
		clientFor := func(id string) *http.Client {
			return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: riskRoots, Certificates: []tls.Certificate{newTestTLSLeaf(t, riskClientCA, riskClientKey, true, id)}}}, Timeout: 14 * time.Second}
		}
		tenantPrefix := "spiffe://platform.example/ns/" + principal.TenantID + "/sa/"
		evaluatorID := tenantPrefix + riskauthority.RoleRiskEvaluator
		policyDoc, _ := json.Marshal(map[string]string{"scope": "local-fixed-read", "action_hash": hash})
		policyDigest := sha256.Sum256(policyDoc)
		now := time.Now().UTC().Truncate(time.Microsecond)
		manifest := riskauthority.PolicyManifest{SchemaVersion: riskauthority.PolicySchemaV1, TenantID: principal.TenantID, PolicyVersion: "policy-1", PolicyDigest: hex.EncodeToString(policyDigest[:]), EvaluatorSPIFFE: evaluatorID, EvaluatorPublicKey: base64.StdEncoding.EncodeToString(evalPub), PolicyDocument: policyDoc, NotBefore: now.Add(-time.Minute), ExpiresAt: expiry}
		sign := func(v any, k ed25519.PrivateKey) string {
			b, e := json.Marshal(v)
			if e != nil {
				t.Fatal(e)
			}
			return base64.StdEncoding.EncodeToString(ed25519.Sign(k, b))
		}
		post(clientFor("spiffe://platform.example/ns/risk-authority/sa/policy-admin"), riskListener, riskauthority.PolicyRegisterPath, riskauthority.SignedPolicyManifest{Manifest: manifest, Signature: sign(manifest, rootKey)}, "", 201)
		const riskID = "11111111-1111-4111-8111-111111111111"
		revision := "risk-" + riskID
		freshJSON, _ := json.Marshal(resolved)
		evDigest := sha256.Sum256(freshJSON)
		assertion := riskauthority.EvaluationAssertion{SchemaVersion: riskauthority.EvaluationSchemaV1, AssertionID: riskID, TenantID: principal.TenantID, OperationID: op.OperationID, ActionHash: hash, PolicyVersion: "policy-1", PolicyDigest: manifest.PolicyDigest, EvidenceDigest: hex.EncodeToString(evDigest[:]), Status: riskauthority.StatusAllow, IssuedAt: now, ExpiresAt: expiry}
		post(clientFor(evaluatorID), riskListener, riskauthority.EvaluatePath, riskauthority.SignedEvaluation{Assertion: assertion, Signature: sign(assertion, evalKey)}, "", 201)
		riskClient := newTestTLSLeaf(t, riskClientCA, riskClientKey, true, tenantPrefix+riskauthority.RoleRiskReader)
		risk := certFiles("risk-client", riskClient, riskRoot)
		risk["origin"] = "https://" + riskLn.Addr().String()
		risk["peer"] = riskPeer

		// Official Prometheus binary ingests an isolated workload fixture.
		promBin := os.Getenv("GUARD_LOCAL_PROMETHEUS_BIN")
		if !filepath.IsAbs(promBin) {
			t.Fatal("verified Prometheus binary required")
		}
		workload := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/plain; version=0.0.4")
			_, _ = io.WriteString(w, "# TYPE checkout_request_latency_seconds gauge\ncheckout_request_latency_seconds 0.075\n")
		}))
		defer workload.Close()
		promAddr := reserve()
		promConf := write("prom.yml", []byte("global:\n  scrape_interval: 1s\nscrape_configs:\n  - job_name: local-checkout\n    static_configs:\n      - targets: ['"+strings.TrimPrefix(workload.URL, "http://")+"']\n"))
		promLog, e := os.Create(filepath.Join(dir, "prom.log"))
		if e != nil {
			t.Fatal(e)
		}
		prom := exec.CommandContext(ctx, promBin, "--config.file="+promConf, "--storage.tsdb.path="+filepath.Join(dir, "prom-data"), "--web.listen-address="+promAddr)
		prom.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir}
		prom.Stdout, prom.Stderr = promLog, promLog
		if e = prom.Start(); e != nil {
			t.Fatal(e)
		}
		defer func() { _ = prom.Process.Kill(); _ = prom.Wait(); _ = promLog.Close() }()
		httpLocal := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{Proxy: nil}}
		for deadline := time.Now().Add(25 * time.Second); ; {
			res, e := httpLocal.Get("http://" + promAddr + "/api/v1/query?query=" + url.QueryEscape(provider.LocalMetricsQuery))
			if e == nil {
				raw, _ := io.ReadAll(io.LimitReader(res.Body, 32768))
				_ = res.Body.Close()
				if res.StatusCode == 200 && bytes.Contains(raw, []byte("0.075")) {
					break
				}
			}
			if time.Now().After(deadline) {
				t.Fatal("real Prometheus did not scrape workload")
			}
			time.Sleep(250 * time.Millisecond)
		}
		// Count only actual executor-origin requests after provider authorization,
		// not the preceding direct readiness query. Forward to real Prometheus.
		proxyURL, _ := url.Parse("http://" + promAddr)
		proxy := httputil.NewSingleHostReverseProxy(proxyURL)
		proxy.Transport = &http.Transport{Proxy: nil}
		var queries atomic.Int64
		metricsPeer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != "GET" || r.URL.Path != "/api/v1/query" || r.URL.Query().Get("query") != provider.LocalMetricsQuery {
				w.WriteHeader(403)
				return
			}
			queries.Add(1)
			proxy.ServeHTTP(w, r)
		}))
		defer metricsPeer.Close()
		execID := "spiffe://platform.example/ns/executor/sa/local-metrics"
		execServer, execServerRoots := safetyServerCert(t, "spiffe://platform.example/ns/guard/sa/local-executor")
		execCA, execCAKey, _ := newTestTransportCA(t)
		executor := newTestTLSLeaf(t, execCA, execCAKey, true, execID)
		wrongExecutor := newTestTLSLeaf(t, execCA, execCAKey, true, execID)
		execListener := certFiles("executor", execServer, execCA)
		execListener["address"] = reserve()
		execListener["server_spiffe"] = "spiffe://platform.example/ns/guard/sa/local-executor"
		makeExecutorClient := func(c tls.Certificate) *http.Client {
			return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: execServerRoots, Certificates: []tls.Certificate{c}}}, Timeout: 43 * time.Second}
		}
		leafDigest, rootDigest := sha256.Sum256(executor.Certificate[0]), sha256.Sum256(execCA.Raw)
		var credentialActive atomic.Bool
		credentialActive.Store(true)
		registry := peer("executor-credential", "spiffe://platform.example/ns/acp/sa/executor-credential", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var q executorCredentialRequest
			if r.URL.Path != executorCredentialPath || json.NewDecoder(r.Body).Decode(&q) != nil || !credentialActive.Load() || q.ExecutorSPIFFEID != execID || q.LeafSHA256 != hex.EncodeToString(leafDigest[:]) || q.TrustRootSHA256 != hex.EncodeToString(rootDigest[:]) || q.ToolBindingDigest != binding || q.Audience != audience || q.TenantID != principal.TenantID {
				w.WriteHeader(403)
				return
			}
			jsonReply(w, executorCredentialReceipt{executorCredentialRequest: q, Status: "ACTIVE", Revision: 1, ValidUntil: time.Now().UTC().Add(10 * time.Second).Truncate(time.Microsecond)})
		}))
		providerPub, providerKey, e := ed25519.GenerateKey(rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		metrics := map[string]any{"pin": LocalMetricsPin{Tenant: principal.TenantID, Operation: op.OperationID, ActionHash: hash, ApprovalRef: "local-approval", RiskRevision: revision, ValidUntil: expiry}, "issuer": role("issuer", roles.Issuer.Role, roles.Issuer.DSN), "claimer": role("claimer", roles.Claimer.Role, roles.Claimer.DSN), "preflight": role("preflight", roles.Preflight.Role, roles.Preflight.DSN), "result": role("result", roles.Result.Role, roles.Result.DSN), "issuer_spiffe": "spiffe://platform.example/ns/engageguard/sa/permit-issuer", "risk": risk, "credential_registry": registry, "result_catalog_pin": roles.ResultPin, "prometheus_origin": metricsPeer.URL, "receipt_path": filepath.Join(dir, "provider-receipt.json"), "provider_public_key_file": write("provider-public", []byte(base64.StdEncoding.EncodeToString(providerPub))), "provider_signing_key_file": write("provider-private", []byte(base64.StdEncoding.EncodeToString(providerKey))), "executor_spiffe": execID, "executor": execListener}
		cfg["metrics"] = metrics
		claimRaw, _ := json.Marshal(cfg)
		claimConfig := write("claim-config.json", claimRaw)
		claimCmd := exec.CommandContext(ctx, bin, "claim", claimConfig)
		claimOutput, e := claimCmd.CombinedOutput()
		if e != nil {
			t.Fatalf("actual operator claim: %s", claimOutput)
		}
		var attempt struct {
			PermitID  string `json:"permit_id"`
			AttemptID string `json:"attempt_id"`
		}
		if json.Unmarshal(claimOutput, &attempt) != nil || attempt.PermitID == "" || attempt.AttemptID == "" {
			t.Fatal("invalid claim receipt")
		}
		if queries.Load() != 0 {
			t.Fatal("claim dispatched provider")
		}
		// Explicitly restart the same local service with the exact claimed
		// attempt. No automatic action is triggered on restart.
		if e = cmd.Process.Signal(syscall.SIGTERM); e != nil {
			t.Fatal(e)
		}
		if e = cmd.Wait(); e != nil {
			t.Fatal(e)
		}
		_ = log.Close()
		metrics["permit_id"] = attempt.PermitID
		metrics["attempt_id"] = attempt.AttemptID
		fullRaw, _ := json.Marshal(cfg)
		fullConfig := write("execution-config.json", fullRaw)
		log, e = os.Create(filepath.Join(dir, "execution-process.log"))
		if e != nil {
			t.Fatal(e)
		}
		cmd = exec.CommandContext(ctx, bin, "serve", fullConfig)
		cmd.Stdout, cmd.Stderr = log, log
		if e = cmd.Start(); e != nil {
			t.Fatal(e)
		}
		for deadline := time.Now().Add(20 * time.Second); ; {
			b, _ := os.ReadFile(log.Name())
			if bytes.Contains(b, []byte("execute=true result=true")) {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("execution command not ready: %s", b)
			}
			time.Sleep(75 * time.Millisecond)
		}
		post(makeExecutorClient(wrongExecutor), execListener, LocalMetricsExecutePath, nil, "", 409)
		if queries.Load() != 0 {
			t.Fatal("wrong executor touched provider")
		}
		post(makeExecutorClient(executor), execListener, LocalMetricsExecutePath, nil, "", 204)
		post(makeExecutorClient(executor), execListener, LocalMetricsExecutePath, nil, "", 409)
		if queries.Load() != 1 {
			t.Fatalf("actual Prometheus read count=%d", queries.Load())
		}
		resultURL := "https://" + admissionListener["address"].(string) + LocalKnownReadResultPath + op.OperationID
		getResult := func(want int) map[string]any {
			t.Helper()
			res, e := admissionClient.Get(resultURL)
			if e != nil {
				t.Fatal(e)
			}
			defer res.Body.Close()
			b, _ := io.ReadAll(io.LimitReader(res.Body, 8192))
			if res.StatusCode != want {
				t.Fatalf("result status=%d want=%d body=%s", res.StatusCode, want, b)
			}
			var result map[string]any
			_ = json.Unmarshal(b, &result)
			return result
		}
		result := getResult(200)
		if result["operation_id"] != op.OperationID || result["attempt_id"] != attempt.AttemptID || result["value"] != "0.075" {
			t.Fatalf("actual result differs: %+v", result)
		}
		var state, digest string
		var count int
		if err := admin.QueryRowContext(ctx, `SELECT i.state,k.evidence_digest,(SELECT count(*) FROM guard_known_read_results) FROM guard_operation_intents i JOIN guard_known_read_results k ON k.operation_id=i.operation_id WHERE i.operation_id=$1::uuid`, op.OperationID).Scan(&state, &digest, &count); err != nil || state != "SUCCEEDED" || digest != result["evidence_digest"] || count != 1 {
			t.Fatalf("actual terminal result %s %s %d %v", state, digest, count, err)
		}
		credentialActive.Store(false)
		post(makeExecutorClient(executor), execListener, LocalMetricsExecutePath, nil, "", 409)
		post(clientFor(tenantPrefix+riskauthority.RoleRiskRevoker), riskListener, riskauthority.RevokePath, riskauthority.RevokeRequest{SchemaVersion: riskauthority.RevokeRequestSchemaV1, TenantID: principal.TenantID, DecisionID: riskID, ExpectedRevision: revision, ReasonDigest: hex.EncodeToString(evDigest[:])}, "", 200)
		getResult(403)
		if queries.Load() != 1 {
			t.Fatal("revocation repeated actual provider read")
		}
		t.Logf("GUARD_LITERAL_LOCAL_REFERENCE_EXECUTION_PASS operation=%s evidence=%s normal_ack=true actual_prometheus_reads=1 result=1 success=true wrong_leaf=denied revoked_result=denied risk=real postgres=real mtls=real upstream_peers=fixture", op.OperationID, digest)
		return
	}
	reviewerAllowed.Store(false)
	query := struct {
		OperationID string `json:"operation_id"`
		ApprovalID  string `json:"approval_id"`
	}{op.OperationID, "local-approval"}
	post(reviewClient, reviewListener, "/internal/v1/approvals:query", query, "", 403)
	sourceDenied.Store(true)
	post(admissionClient, admissionListener, "/v1/action-submissions", sub, "literal-reference-key", 403)
	var accept, ident, approvals, permits int
	if err := admin.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM guard_action_operations),(SELECT count(*) FROM guard_original_runtime_identities),(SELECT count(*) FROM guard_approval_events),(SELECT count(*) FROM guard_permits)`).Scan(&accept, &ident, &approvals, &permits); err != nil || accept != 1 || ident != 1 || approvals != 2 || permits != 0 {
		t.Fatalf("literal frontend durable evidence %d/%d/%d/%d %v", accept, ident, approvals, permits, err)
	}
	t.Log("GUARD_LITERAL_LOCAL_REFERENCE_FRONTEND_PASS admission=1 original_identity=1 approval_events=2 permits=0 source_revoke=denied reviewer_revoke=denied postgres=real mtls=real upstream_peers=fixture")
}

// The literal installer runs under a non-superuser owner in a new database,
// before any restricted service starts. Repeated init must fail without
// mutating the independently pinned, already installed profile.
func isolatedLiteralLocalProfile(t *testing.T, bin string) (string, string, *sql.DB, *pgx.ConnConfig, *pgx.ConnConfig, string) {
	t.Helper()
	cfg, err := pgx.ParseConfig(os.Getenv("GUARD_PG_DSN"))
	if err != nil || cfg.Host != "127.0.0.1" || cfg.Database != "guard_ci" || cfg.TLSConfig != nil || len(cfg.Fallbacks) != 0 {
		t.Skip("isolated loopback guard_ci bootstrap required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	bootstrap := stdlib.OpenDB(*cfg)
	t.Cleanup(func() { _ = bootstrap.Close() })
	var actual string
	if err := bootstrap.QueryRowContext(ctx, "SELECT current_database()").Scan(&actual); err != nil || actual != "guard_ci" {
		t.Fatal("wrong bootstrap database")
	}
	suffix := strconv.FormatInt(time.Now().UnixNano(), 10)
	database, owner, writer, reader := "guard_bound_ci_"+suffix, "guard_local_owner_"+suffix, "guard_bound_writer_"+suffix, "guard_bound_reader_"+suffix
	execSQL := func(db *sql.DB, q string) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	secret := func() string {
		var raw [24]byte
		if _, err := rand.Read(raw[:]); err != nil {
			t.Fatal(err)
		}
		return hex.EncodeToString(raw[:])
	}
	ownerPass, writerPass, readerPass := secret(), secret(), secret()
	for _, r := range []struct{ name, pass string }{{owner, ownerPass}, {writer, writerPass}, {reader, readerPass}} {
		execSQL(bootstrap, "CREATE ROLE "+r.name+" LOGIN NOSUPERUSER NOCREATEROLE NOCREATEDB NOBYPASSRLS PASSWORD '"+r.pass+"'")
	}
	execSQL(bootstrap, "CREATE DATABASE "+database+" OWNER "+owner+" TEMPLATE template0")
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if _, err := bootstrap.ExecContext(ctx, "DROP DATABASE "+database+" WITH (FORCE)"); err != nil {
			t.Error(err)
		}
		for _, r := range []string{writer, reader, owner} {
			if _, err := bootstrap.ExecContext(ctx, "DROP ROLE "+r); err != nil {
				t.Error(err)
			}
		}
	})
	execSQL(bootstrap, "REVOKE TEMPORARY ON DATABASE "+database+" FROM PUBLIC")
	adminCfg := cfg.Copy()
	adminCfg.Database = database
	adminCfg.RuntimeParams["search_path"] = "guard_bound"
	admin := stdlib.OpenDB(*adminCfg)
	t.Cleanup(func() { _ = admin.Close() })
	execSQL(admin, "CREATE SCHEMA guard_bound AUTHORIZATION "+owner)
	dir, err := os.MkdirTemp(t.TempDir(), "owner-init-")
	if err != nil {
		t.Fatal(err)
	}
	u := url.URL{Scheme: "postgres", User: url.UserPassword(owner, ownerPass), Host: net.JoinHostPort(cfg.Host, strconv.Itoa(int(cfg.Port))), Path: "/" + database, RawQuery: "sslmode=disable"}
	file := filepath.Join(dir, "owner.dsn")
	if err := os.WriteFile(file, []byte(u.String()), 0600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.CommandContext(ctx, bin, "init", file).CombinedOutput()
	if err != nil {
		t.Fatalf("literal fresh owner initialization: %s", out)
	}
	var receipt struct {
		Profile    string `json:"profile"`
		CatalogPin string `json:"catalog_pin"`
	}
	if json.Unmarshal(out, &receipt) != nil || receipt.Profile != "guard-bound-known-read-v21" || len(receipt.CatalogPin) != 64 {
		t.Fatal("missing explicit catalog pin")
	}
	if err := exec.CommandContext(ctx, bin, "init", file).Run(); err == nil {
		t.Fatal("repeated owner init was accepted")
	}
	var count, latest int
	if err := admin.QueryRowContext(ctx, "SELECT count(*),max(version) FROM guard_schema_migrations").Scan(&count, &latest); err != nil || count != 21 || latest != 21 {
		t.Fatalf("profile migration count %d/%d %v", count, latest, err)
	}
	for _, r := range []string{writer, reader} {
		execSQL(admin, "GRANT USAGE ON SCHEMA guard_bound TO "+r)
	}
	for _, table := range []string{"guard_action_operations", "guard_accepted_submission_snapshots", "guard_original_runtime_identities"} {
		execSQL(admin, "GRANT SELECT, INSERT ON "+table+" TO "+writer)
		execSQL(admin, "GRANT SELECT ON "+table+" TO "+reader)
	}
	execSQL(admin, "GRANT SELECT ON guard_schema_migrations TO "+writer)
	execSQL(admin, "GRANT INSERT ON guard_outbox_events TO "+writer)
	wc, rc := adminCfg.Copy(), adminCfg.Copy()
	wc.User, wc.Password = writer, writerPass
	rc.User, rc.Password = reader, readerPass
	t.Log("GUARD_LITERAL_LOCAL_REFERENCE_FRESH_OWNER_PASS profile=v21 non_superuser_owner=true second_init=denied ledger=21")
	return writer, reader, admin, wc, rc, receipt.CatalogPin
}
