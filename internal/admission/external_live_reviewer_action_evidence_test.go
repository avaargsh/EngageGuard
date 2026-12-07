package admission

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/avaargsh/EngageGuard/internal/acceptance/postgres"
	"github.com/avaargsh/EngageGuard/internal/action"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

// This test runs the real Guard handler with persisted accepted intent and an
// independently compiled ACP client. The ActionRequest resolver is a fixture,
// not a production authority; no reviewer grant, Permit or effect is issued.
func TestExternalLiveReviewerActionEvidence(t *testing.T) {
	if os.Getenv("GUARD_LIVE_ACTION_EVIDENCE") != "1" {
		t.Skip("requires pinned external ACP evidence client")
	}
	required := func(name string) string {
		t.Helper()
		v := os.Getenv(name)
		if v == "" {
			t.Fatalf("missing interop configuration %s", name)
		}
		return v
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cfg, err := pgx.ParseConfig(required("GUARD_ACTION_EVIDENCE_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	admin := stdlib.OpenDB(*cfg)
	defer admin.Close()
	schema := fmt.Sprintf("guard_action_evidence_%d", time.Now().UnixNano())
	if _, err := admin.ExecContext(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if _, err := admin.ExecContext(cleanup, "DROP SCHEMA "+schema+" CASCADE"); err != nil {
			t.Error(err)
		}
	}()
	cfg.RuntimeParams["search_path"] = schema
	db := stdlib.OpenDB(*cfg)
	defer db.Close()
	if err := postgres.Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	store, err := postgres.NewWithTrustedSchema(db, schema)
	if err != nil {
		t.Fatal(err)
	}
	q, accepted, resolved := reviewerActionEvidenceFixture(t)
	op, created, err := store.Accept(ctx, q.Intent.TenantID, "live-action-evidence", accepted.value.Raw)
	if err != nil || !created || op.Status != "ACCEPTED" {
		t.Fatalf("persist accepted operation: %+v %v", op, err)
	}
	q.Intent.OperationID = op.OperationID
	resolved.value.OperationID = op.OperationID
	q.Intent.ActionHash, err = action.ActionHash(resolved.value)
	if err != nil {
		t.Fatal(err)
	}
	resolver, err := NewReviewerActionEvidenceResolver(store, liveReviewerResolvedFixture{value: resolved.value})
	if err != nil {
		t.Fatal(err)
	}
	handler, err := NewReviewerActionEvidenceHandler(resolver, reviewerEvidenceTestPeer, q.Intent.TenantID)
	if err != nil {
		t.Fatal(err)
	}
	dir := required("GUARD_ACTION_EVIDENCE_CERT_DIR")
	serverCert, err := tls.LoadX509KeyPair(filepath.Join(dir, "server.crt"), filepath.Join(dir, "server.key"))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	pem, err := os.ReadFile(filepath.Join(dir, "ca.crt"))
	if err != nil || !roots.AppendCertsFromPEM(pem) {
		t.Fatal("missing disposable mTLS CA")
	}
	server, err := NewReviewerActionEvidenceMTLSServer("127.0.0.1:0", handler, serverCert, roots)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", server.Addr)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = server.ServeTLS(listener, "", "") }()
	defer server.Close()
	raw, err := json.Marshal(q)
	if err != nil {
		t.Fatal(err)
	}
	binding, err := json.Marshal(struct {
		Request          ReviewerActionEvidenceRequest `json:"request"`
		SubmissionDigest string                        `json:"submission_digest"`
		ActionHash       string                        `json:"action_hash"`
	}{q, op.SubmissionDigest, q.Intent.ActionHash})
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(append([]byte("guard/reviewer-action-evidence/v1\x00"), binding...))
	cmd := exec.CommandContext(ctx, required("GUARD_ACTION_EVIDENCE_ACP_BIN"), "-test.v", "-test.run", "^TestExternalGuardActionEvidenceClientLive$")
	cmd.Env = []string{
		"ACP_LIVE_ACTION_EVIDENCE=1",
		"ACP_ACTION_EVIDENCE_ORIGIN=https://" + listener.Addr().String(),
		"ACP_ACTION_EVIDENCE_CERT_DIR=" + dir,
		"ACP_ACTION_EVIDENCE_DIGEST=" + hex.EncodeToString(digest[:]),
	}
	cmd.Stdin = bytes.NewReader(raw)
	out, err := cmd.CombinedOutput()
	t.Log(string(out))
	if err != nil || !strings.Contains(string(out), "ACP_ACTION_EVIDENCE_CLIENT_LIVE_PASS") {
		t.Fatalf("independent ACP client failed: %v", err)
	}
	formal := exec.CommandContext(ctx, required("GUARD_ACTION_EVIDENCE_FORMAL_BIN"), "-test.v", "-test.run", "^TestExternalGuardReviewerActionTransactionLive$")
	formal.Env = []string{
		"PGTEST_DSN=" + required("GUARD_ACTION_EVIDENCE_DSN"),
		"ACP_ACTION_EVIDENCE_ORIGIN=https://" + listener.Addr().String(),
		"ACP_ACTION_EVIDENCE_CERT_DIR=" + dir,
		"ACP_ACTION_EVIDENCE_OPERATION=" + q.Intent.OperationID,
		"ACP_ACTION_EVIDENCE_HASH=" + q.Intent.ActionHash,
	}
	out, err = formal.CombinedOutput()
	t.Log(string(out))
	if err != nil || !strings.Contains(string(out), "ACP_REMOTE_EVIDENCE_TRANSACTION_PASS") {
		t.Fatalf("independent ACP formal transaction failed: %v", err)
	}
	var operations, permits, effects int
	if err := db.QueryRowContext(ctx, "SELECT (SELECT count(*) FROM guard_action_operations),(SELECT count(*) FROM guard_permits),(SELECT count(*) FROM guard_execution_audit)").Scan(&operations, &permits, &effects); err != nil || operations != 1 || permits != 0 || effects != 0 {
		t.Fatalf("unexpected persisted effects: operations=%d permits=%d effects=%d err=%v", operations, permits, effects, err)
	}
	t.Log("GUARD_ACP_ACTION_EVIDENCE_INTEROP_PASS postgres=real mtls=real operations=1 permits=0 effects=0 resolver=fixture production=false")
}
