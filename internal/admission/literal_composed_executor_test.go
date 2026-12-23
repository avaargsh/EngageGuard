package admission

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// The test-side bound source has already accepted the exact operation
// and the independent reviewer/risk processes issued and claimed its
// permit. Swap the listening process, not its identity or database.
type literalGuardTakeover struct {
	cfg           composedBoundFixture
	principal     Principal
	address       string
	admissionCert tls.Certificate
	runtimeCA     *x509.Certificate
	stopOriginal  func()
	front         *literalGuardFront
}
type literalGuardExecutionSpec struct {
	pin                                          LocalMetricsPin
	riskOrigin                                   string
	riskCert                                     tls.Certificate
	riskRoot                                     *x509.Certificate
	executorRoot                                 *x509.Certificate
	executorSPIFFE                               string
	executorCert, wrongCert                      tls.Certificate
	providerPublic                               ed25519.PublicKey
	providerKey                                  ed25519.PrivateKey
	promOrigin, receiptPath, permitID, attemptID string
}

func (b *literalGuardTakeover) execute(t *testing.T, ctx context.Context, s literalGuardExecutionSpec) {
	t.Helper()
	if b == nil || !filepath.IsAbs(b.cfg.LiteralGuardBin) || os.Getenv("GUARD_COMPOSED_FORMAL_REVIEWER") != "1" {
		t.Fatal("literal Guard takeover requires exact independently authorized fixture")
	}
	dir := t.TempDir()
	write := func(name string, raw []byte) string {
		t.Helper()
		p := filepath.Join(dir, name)
		if e := os.WriteFile(p, raw, 0600); e != nil {
			t.Fatal("literal private config unavailable")
		}
		return p
	}
	certFiles := func(name string, cert tls.Certificate, root *x509.Certificate) map[string]any {
		t.Helper()
		var chain []byte
		for _, der := range cert.Certificate {
			chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
		}
		key, e := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
		if e != nil {
			t.Fatal(e)
		}
		return map[string]any{"cert_file": write(name+".pem", chain), "key_file": write(name+".key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})),
			"ca_file": write(name+"-ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw}))}
	}
	endpoint := func(name, env string) map[string]any {
		t.Helper()
		read := func(kind string) []byte {
			data, e := os.ReadFile(os.Getenv("GUARD_COMPOSED_" + env + "_" + kind))
			if e != nil {
				t.Fatal("missing genuine authority credential")
			}
			return data
		}
		return map[string]any{"origin": os.Getenv("GUARD_COMPOSED_" + env + "_ORIGIN"), "peer": os.Getenv("GUARD_COMPOSED_" + env + "_PEER"),
			"cert_file": write(name+".pem", read("CERT")), "key_file": write(name+".key", read("KEY")), "ca_file": write(name+"-ca.pem", read("ROOTS"))}
	}
	reserve := func() string {
		l, e := net.Listen("tcp", "127.0.0.1:0")
		if e != nil {
			t.Fatal(e)
		}
		a := l.Addr().String()
		_ = l.Close()
		return a
	}
	makeListener := func(name string, root *x509.Certificate) (map[string]any, *x509.CertPool) {
		peer := "spiffe://platform.example/ns/guard/sa/" + name
		cert, roots := safetyServerCert(t, peer)
		m := certFiles("listener-"+name, cert, root)
		m["address"] = reserve()
		m["server_spiffe"] = peer
		return m, roots
	}
	role := func(name string, r metricsRole) map[string]any {
		return map[string]any{"role": r.Role, "dsn_file": write(name+".dsn", []byte(r.DSN))}
	}
	f := b.cfg.Metrics
	// These two dedicated inactive listeners use separate fixture roots.
	// All approval mutations remain the independently verified actual
	// reviewer process that preceded this takeover.
	evidenceRoot, _, _ := newTestTransportCA(t)
	reviewerRoot, _, _ := newTestTransportCA(t)
	evidence, _ := makeListener("evidence", evidenceRoot)
	review, _ := makeListener("review", reviewerRoot)
	executor, executorRoots := makeListener("executor", s.executorRoot)
	admissionListener := certFiles("listener-admission", b.admissionCert, b.runtimeCA)
	admissionListener["address"] = b.address
	admissionListener["server_spiffe"] = "spiffe://platform.example/ns/guard/sa/admission"
	risk := certFiles("risk-reader", s.riskCert, s.riskRoot)
	risk["origin"] = s.riskOrigin
	risk["peer"] = "spiffe://platform.example/ns/risk-authority/sa/api"
	metrics := map[string]any{"pin": s.pin, "issuer": role("issuer", f.Issuer), "claimer": role("claimer", f.Claimer),
		"preflight": role("preflight", f.Preflight), "result": role("result", f.Result), "result_catalog_pin": f.ResultPin,
		"issuer_spiffe": "spiffe://platform.example/ns/engageguard/sa/permit-issuer", "risk": risk, "credential_registry": endpoint("registry", "ACP"),
		"permit_id": s.permitID, "attempt_id": s.attemptID, "prometheus_origin": s.promOrigin, "receipt_path": s.receiptPath,
		"provider_public_key_file":  write("provider-public", []byte(base64.StdEncoding.EncodeToString(s.providerPublic))),
		"provider_signing_key_file": write("provider-signing", []byte(base64.StdEncoding.EncodeToString(s.providerKey))),
		"executor_spiffe":           s.executorSPIFFE, "executor": executor}
	cfg := map[string]any{"schema": "guard.local-reference.v1", "tenant": b.principal.TenantID, "trust_domain": "platform.example",
		"runtime_principal": map[string]string{"subject": b.principal.SubjectID, "actor": b.principal.ActorID, "workload": b.principal.WorkloadID, "spiffe": runtimeSPIFFE},
		"reviewer_spiffe":   "spiffe://platform.example/reviewer/isolated-metrics-reviewer", "reviewer_actor": "isolated-metrics-reviewer", "acp_reviewer_issuer_spiffe": formalIssuerPeer,
		"writer": role("writer", metricsRole{DSN: b.cfg.WriterDSN, Role: b.cfg.WriterRole}), "reader": role("reader", metricsRole{DSN: b.cfg.ReaderDSN, Role: b.cfg.ReaderRole}),
		"approval_writer": role("approval-writer", f.ApprovalWriter), "approval_reader": role("approval-reader", f.ApprovalReader),
		"runtime": endpoint("runtime", "RUNTIME"), "decision": endpoint("decision", "DECISION"), "runtime_execution": endpoint("execution", "EXECUTION"),
		"acp_capability": endpoint("capability", "ACP"), "acp_reviewer": endpoint("reviewer", "ACP"),
		"admission": admissionListener, "review_evidence": evidence, "approval": review, "metrics": metrics}
	if b.front != nil {
		// Preserve actual frontend listener identity and original trusted
		// issuer/reviewer roots during the explicit claimed-attempt restart.
		for k, v := range b.front.config {
			if k != "metrics" {
				cfg[k] = v
			}
		}
	}
	raw, e := json.Marshal(cfg)
	if e != nil {
		t.Fatal(e)
	}
	config := write("guard.json", raw)
	// Same mTLS server identity, same bound DB and unchanged Runtime peer.
	// No two admission/execution processes serve the same address.
	b.stopOriginal()
	log, e := os.Create(filepath.Join(dir, "literal-guard.log"))
	if e != nil {
		t.Fatal(e)
	}
	cmd := exec.CommandContext(ctx, b.cfg.LiteralGuardBin, "serve", config)
	cmd.Stdout, cmd.Stderr = log, log
	if e := cmd.Start(); e != nil {
		_ = log.Close()
		t.Fatal(e)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		_ = log.Close()
		if t.Failed() {
			raw, _ := os.ReadFile(log.Name())
			t.Logf("literal Guard: %s", raw)
		}
	})
	for deadline := time.Now().Add(15 * time.Second); ; {
		raw, _ := os.ReadFile(log.Name())
		if bytes.Contains(raw, []byte("execute=true result=true")) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("literal Guard not ready: %s", raw)
		}
		time.Sleep(75 * time.Millisecond)
	}
	invoke := func(cert tls.Certificate, want int) {
		t.Helper()
		h := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: executorRoots, Certificates: []tls.Certificate{cert}}}, Timeout: 35 * time.Second}
		defer h.CloseIdleConnections()
		req, e := http.NewRequestWithContext(ctx, "POST", "https://"+executor["address"].(string)+LocalMetricsExecutePath, nil)
		if e != nil {
			t.Fatal(e)
		}
		resp, e := h.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		defer resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("literal Guard executor status %d want %d", resp.StatusCode, want)
		}
	}
	invoke(s.wrongCert, 409)
	invoke(s.executorCert, 204)
	invoke(s.executorCert, 409)
	t.Logf("GUARD_LITERAL_COMPOSED_EXECUTOR_PASS operation=%s attempt=%s wrong_leaf=denied repeat=denied same_listener=true", s.pin.Operation, s.attemptID)
}
