package admission

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/avaargsh/EngageGuard/internal/action"
)

// All role logins and upstream identities are independently provisioned
// by the existing real Golden Path controller. The process owns only its
// explicit local configuration and the same bound ledger.
type literalGuardFront struct {
	t                          *testing.T
	ctx                        context.Context
	b                          *literalGuardTakeover
	dir                        string
	config                     map[string]any
	configPath                 string
	evidenceOrigin, evidenceCA string
	reviewOrigin               string
	reviewRoots                *x509.CertPool
	reviewer, wrongReviewer    tls.Certificate
	proc                       *exec.Cmd
	log                        *os.File
}

func (f *literalGuardFront) write(name string, data []byte) string {
	f.t.Helper()
	p := filepath.Join(f.dir, name)
	if e := os.WriteFile(p, data, 0600); e != nil {
		f.t.Fatal("private literal frontend file unavailable")
	}
	return p
}
func (f *literalGuardFront) credential(name string, cert tls.Certificate, ca *x509.Certificate) map[string]any {
	f.t.Helper()
	var chain []byte
	for _, der := range cert.Certificate {
		chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	key, e := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if e != nil {
		f.t.Fatal(e)
	}
	return map[string]any{"cert_file": f.write(name+".pem", chain), "key_file": f.write(name+".key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})),
		"ca_file": f.write(name+"-ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw}))}
}
func (f *literalGuardFront) endpoint(name, env string) map[string]any {
	f.t.Helper()
	get := func(kind string) []byte {
		raw, e := os.ReadFile(os.Getenv("GUARD_COMPOSED_" + env + "_" + kind))
		if e != nil {
			f.t.Fatal("actual authority file unavailable")
		}
		return raw
	}
	return map[string]any{"origin": os.Getenv("GUARD_COMPOSED_" + env + "_ORIGIN"), "peer": os.Getenv("GUARD_COMPOSED_" + env + "_PEER"),
		"cert_file": f.write(name+".pem", get("CERT")), "key_file": f.write(name+".key", get("KEY")), "ca_file": f.write(name+"-ca.pem", get("ROOTS"))}
}
func (f *literalGuardFront) role(name string, r metricsRole) map[string]any {
	return map[string]any{"role": r.Role, "dsn_file": f.write(name+".dsn", []byte(r.DSN))}
}
func (f *literalGuardFront) reserve() string {
	f.t.Helper()
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		f.t.Fatal(e)
	}
	a := l.Addr().String()
	_ = l.Close()
	return a
}
func (f *literalGuardFront) store(name string, cfg map[string]any) string {
	f.t.Helper()
	raw, e := json.Marshal(cfg)
	if e != nil {
		f.t.Fatal(e)
	}
	return f.write(name, raw)
}
func cloneConfig(c map[string]any) map[string]any {
	m := map[string]any{}
	for k, v := range c {
		m[k] = v
	}
	return m
}
func newLiteralGuardFront(t *testing.T, ctx context.Context, b *literalGuardTakeover) *literalGuardFront {
	t.Helper()
	f := &literalGuardFront{t: t, ctx: ctx, b: b, dir: t.TempDir()}
	syncDir := os.Getenv("GUARD_COMPOSED_SYNC_DIR")
	if !filepath.IsAbs(syncDir) {
		t.Fatal("formal reviewer sync dir unavailable")
	}
	caPEM := waitFormalReviewerMarker(t, ctx, filepath.Join(syncDir, "formal-review-client-ca.pem"))
	block, rest := pem.Decode(caPEM)
	if block == nil || len(bytes.TrimSpace(rest)) != 0 {
		t.Fatal("formal issuer CA invalid")
	}
	formalCA, e := x509.ParseCertificate(block.Bytes)
	if e != nil {
		t.Fatal(e)
	}
	const literalEvidencePeer = "spiffe://platform.example/ns/guard/sa/reviewer-evidence"
	evidenceCert, _ := safetyServerCert(t, literalEvidencePeer)
	if len(evidenceCert.Certificate) < 2 {
		t.Fatal("evidence server CA missing")
	}
	evidenceRoot, e := x509.ParseCertificate(evidenceCert.Certificate[1])
	if e != nil {
		t.Fatal(e)
	}
	evidence := f.credential("evidence", evidenceCert, formalCA)
	evidence["address"] = f.reserve()
	evidence["server_spiffe"] = literalEvidencePeer
	f.evidenceOrigin = "https://" + evidence["address"].(string)
	f.evidenceCA = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: evidenceRoot.Raw}))
	reviewerCA, reviewerKey, _ := newTestTransportCA(t)
	f.reviewer = newTestTLSLeaf(t, reviewerCA, reviewerKey, true, "spiffe://platform.example/reviewer/isolated-metrics-reviewer")
	f.wrongReviewer = newTestTLSLeaf(t, reviewerCA, reviewerKey, true, "spiffe://platform.example/reviewer/isolated-metrics-other")
	const reviewPeer = "spiffe://platform.example/ns/guard/sa/review"
	reviewCert, reviewRoots := safetyServerCert(t, reviewPeer)
	f.reviewRoots = reviewRoots
	review := f.credential("review", reviewCert, reviewerCA)
	review["address"] = f.reserve()
	review["server_spiffe"] = reviewPeer
	f.reviewOrigin = "https://" + review["address"].(string)
	admit := f.credential("admission", b.admissionCert, b.runtimeCA)
	admit["address"] = b.address
	admit["server_spiffe"] = "spiffe://platform.example/ns/guard/sa/admission"
	m := b.cfg.Metrics
	f.config = map[string]any{"schema": "guard.local-reference.v1", "tenant": b.principal.TenantID, "trust_domain": "platform.example",
		"runtime_principal": map[string]string{"subject": b.principal.SubjectID, "actor": b.principal.ActorID, "workload": b.principal.WorkloadID, "spiffe": runtimeSPIFFE},
		"reviewer_spiffe":   "spiffe://platform.example/reviewer/isolated-metrics-reviewer", "reviewer_actor": "isolated-metrics-reviewer", "acp_reviewer_issuer_spiffe": formalIssuerPeer,
		"writer": f.role("writer", metricsRole{DSN: b.cfg.WriterDSN, Role: b.cfg.WriterRole}), "reader": f.role("reader", metricsRole{DSN: b.cfg.ReaderDSN, Role: b.cfg.ReaderRole}),
		"approval_writer": f.role("approval-writer", m.ApprovalWriter), "approval_reader": f.role("approval-reader", m.ApprovalReader),
		"runtime": f.endpoint("runtime", "RUNTIME"), "decision": f.endpoint("decision", "DECISION"), "runtime_execution": f.endpoint("execution", "EXECUTION"),
		"acp_capability": f.endpoint("capability", "ACP"), "acp_reviewer": f.endpoint("reviewer", "ACP"),
		"admission": admit, "review_evidence": evidence, "approval": review}
	f.configPath = f.store("front.json", f.config)
	b.stopOriginal()
	f.proc = exec.CommandContext(ctx, b.cfg.LiteralGuardBin, "serve", f.configPath)
	f.log, e = os.Create(filepath.Join(f.dir, "front.log"))
	if e != nil {
		t.Fatal(e)
	}
	f.proc.Stdout, f.proc.Stderr = f.log, f.log
	if e := f.proc.Start(); e != nil {
		_ = f.log.Close()
		t.Fatal(e)
	}
	t.Cleanup(f.stop)
	for deadline := time.Now().Add(15 * time.Second); ; {
		raw, _ := os.ReadFile(f.log.Name())
		if bytes.Contains(raw, []byte("execute=false result=false")) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("literal Guard front not ready: %s", raw)
		}
		time.Sleep(75 * time.Millisecond)
	}
	t.Log("GUARD_LITERAL_FRONTEND_READY_PASS real_authorities=true separate_mtls=true")
	return f
}
func (f *literalGuardFront) stop() {
	if f.proc == nil {
		return
	}
	_ = f.proc.Process.Signal(syscall.SIGTERM)
	_ = f.proc.Wait()
	_ = f.log.Close()
	if f.t.Failed() {
		raw, _ := os.ReadFile(f.log.Name())
		f.t.Logf("literal Guard front: %s", raw)
	}
	f.proc = nil
}
func (f *literalGuardFront) command(args ...string) ([]byte, error) {
	f.t.Helper()
	return exec.CommandContext(f.ctx, f.b.cfg.LiteralGuardBin, args...).Output()
}
func (f *literalGuardFront) prepare(resolved action.ActionRequest, hash, approvalID string, expiry time.Time) {
	f.t.Helper()
	if _, e := f.command("prepare-review", f.configPath, resolved.OperationID, "0000000000000000000000000000000000000000000000000000000000000000", approvalID, expiry.Format(time.RFC3339Nano)); e == nil {
		f.t.Fatal("literal wrong action prepared review")
	}
	out, e := f.command("prepare-review", f.configPath, resolved.OperationID, hash, approvalID, expiry.Format(time.RFC3339Nano))
	var receipt struct {
		OperationID string `json:"operation_id"`
		ActionHash  string `json:"action_hash"`
		ApprovalID  string `json:"approval_id"`
		Status      string `json:"status"`
	}
	if e != nil || json.Unmarshal(out, &receipt) != nil || receipt.OperationID != resolved.OperationID || receipt.ActionHash != hash || receipt.ApprovalID != approvalID || receipt.Status != "PENDING" {
		f.t.Fatal("literal pending approval not created")
	}
	f.t.Logf("GUARD_LITERAL_PREPARE_REVIEW_PASS operation=%s", resolved.OperationID)
}
func (f *literalGuardFront) reviewClient(wrong bool) *http.Client {
	cert := f.reviewer
	if wrong {
		cert = f.wrongReviewer
	}
	h := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: f.reviewRoots, Certificates: []tls.Certificate{cert}}}, Timeout: 20 * time.Second}
	f.t.Cleanup(h.CloseIdleConnections)
	return h
}
func (f *literalGuardFront) claim(pin LocalMetricsPin, riskOrigin string, riskCert tls.Certificate, riskRoot *x509.Certificate) (string, string) {
	f.t.Helper()
	m := f.b.cfg.Metrics
	risk := f.credential("claim-risk", riskCert, riskRoot)
	risk["origin"] = riskOrigin
	risk["peer"] = "spiffe://platform.example/ns/risk-authority/sa/api"
	cfg := cloneConfig(f.config)
	cfg["metrics"] = map[string]any{"pin": pin, "issuer": f.role("claim-issuer", m.Issuer), "claimer": f.role("claim-claimer", m.Claimer),
		"issuer_spiffe": "spiffe://platform.example/ns/engageguard/sa/permit-issuer", "risk": risk}
	path := f.store("claim.json", cfg)
	out, e := f.command("claim", path)
	var receipt struct {
		OperationID string `json:"operation_id"`
		ActionHash  string `json:"action_hash"`
		PermitID    string `json:"permit_id"`
		AttemptID   string `json:"attempt_id"`
	}
	if e != nil || json.Unmarshal(out, &receipt) != nil || receipt.OperationID != pin.Operation || receipt.ActionHash != pin.ActionHash || !acceptedOperationID(receipt.PermitID) || !acceptedOperationID(receipt.AttemptID) {
		f.t.Fatal("literal exact claim refused")
	}
	if _, e := f.command("claim", path); e == nil {
		f.t.Fatal("literal duplicate claim was allowed")
	}
	f.t.Logf("GUARD_LITERAL_CLAIM_PASS operation=%s attempt=%s", receipt.OperationID, receipt.AttemptID)
	return receipt.PermitID, receipt.AttemptID
}
