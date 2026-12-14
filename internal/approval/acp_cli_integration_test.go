package approval

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

const approvalCLIServerURI = "spiffe://review.example/ns/guard/sa/approval"

func approvalCLIServerCertificate(t *testing.T, root *x509.Certificate, rootKey ed25519.PrivateKey) tls.Certificate {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	uri, err := url.Parse(approvalCLIServerURI)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(now.UnixNano()),
		NotBefore:    now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		URIs: []*url.URL{uri}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, root, pub, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// ACP's source-pinned CI sets ACP_APPROVAL_CLI_BIN to its built executable.
// The subprocess is a real consumer of this handler and PostgreSQL-backed
// service. The review authority fixture grants only the test operation; this
// does not qualify production authorization or any protected dispatch.
func assertACPApprovalStatusCLI(t *testing.T, binary, origin string, root *x509.Certificate, cert tls.Certificate, want reviewReceipt) {
	t.Helper()
	if !filepath.IsAbs(binary) {
		t.Fatal("ACP CLI binary must be an explicit absolute path")
	}
	dir := t.TempDir()
	write := func(name, label string, data []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: label, Bytes: data}), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	ca := write("ca.pem", "CERTIFICATE", root.Raw)
	credential := write("reviewer.pem", "CERTIFICATE", cert.Certificate[0])
	private, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	key := write("reviewer.key", "PRIVATE KEY", private)
	clear(private)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, "approval-status", "--operation-id", want.OperationID,
		"--url", origin+"/internal/v1/approvals:query-operation",
		"--ca-file", ca, "--cert-file", credential, "--key-file", key,
		"--reviewer-spiffe", "spiffe://review.example/reviewer/alice", "--server-spiffe", approvalCLIServerURI)
	cmd.Env = []string{"HTTPS_PROXY=http://127.0.0.1:1", "NO_PROXY="}
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("actual ACP approval CLI failed: %v %s", err, stderr.String())
	}
	var got reviewReceipt
	if err := json.Unmarshal(stdout.Bytes(), &got); err != nil || got != want {
		t.Fatalf("ACP CLI did not recover the exact approval receipt: %+v %v", got, err)
	}
	t.Logf("ACP_APPROVAL_CLI_RECOVERY_PASS status=%s revision=%d revoked=%t dispatch=false", got.Status, got.Revision, got.Revoked)
}
