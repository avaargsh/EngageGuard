package approval

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/avaargsh/EngageGuard/internal/action"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

const (
	approvalDecisionCLIPath         = "/internal/v1/approvals:decide"
	approvalDecisionReviewer        = "spiffe://review.example/reviewer/alice"
	approvalDecisionUnknownReviewer = "spiffe://review.example/reviewer/bob"
)

// TestACPApprovalDecisionCLI runs the literal ACP executable against Guard's
// real mTLS handler and PostgreSQL ledger. The first response is deliberately
// lost only after the handler has committed. Replaying the exact request must
// recover the original decision without appending a second event.
func TestACPApprovalDecisionCLI(t *testing.T) {
	binary := os.Getenv("ACP_APPROVAL_CLI_BIN")
	if binary == "" {
		t.Skip("requires the literal ACP CLI built by its source-pinned workflow")
	}
	if !filepath.IsAbs(binary) {
		t.Fatal("ACP CLI binary must be an explicit absolute path")
	}
	dsn := os.Getenv("GUARD_PG_DSN")
	if dsn == "" {
		t.Skip("requires disposable PostgreSQL")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.DefaultQueryExecMode = pgx.QueryExecModeSimpleProtocol
	db := stdlib.OpenDB(*cfg)
	defer db.Close()
	readerDB := stdlib.OpenDB(*cfg)
	defer readerDB.Close()

	schema := fmt.Sprintf("approval_cli_decision_%d", time.Now().UnixNano())
	quoted := `"` + schema + `"`
	if _, err := db.ExecContext(ctx, `CREATE SCHEMA `+quoted); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := db.ExecContext(context.Background(), `DROP SCHEMA `+quoted+` CASCADE`); err != nil {
			t.Error(err)
		}
	}()
	migration, err := os.ReadFile("testdata/approval_candidate.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, strings.ReplaceAll(string(migration), "__SCHEMA__", quoted)); err != nil {
		t.Fatal(err)
	}
	store, err := NewPostgres(db, schema)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := NewPostgres(readerDB, schema)
	if err != nil {
		t.Fatal(err)
	}
	resolved := reviewActionFixture()
	hash, err := action.ActionHash(resolved)
	if err != nil {
		t.Fatal(err)
	}
	binding := Binding{TenantID: resolved.TenantID, OperationID: resolved.OperationID, ActionHash: hash, PolicyVersion: resolved.PolicyVersion}
	var now time.Time
	if err := db.QueryRowContext(ctx, `SELECT pg_catalog.clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	expires := now.Add(5 * time.Minute).Truncate(time.Microsecond)
	pending, err := store.Create(ctx, binding, "approval-cli", "requester", expires)
	if err != nil {
		t.Fatal(err)
	}

	root, rootKey, _ := reviewTestCert(t, nil, nil, "")
	_, _, reviewerCert := reviewTestCert(t, root, rootKey, approvalDecisionReviewer)
	_, _, unknownReviewerCert := reviewTestCert(t, root, rootKey, approvalDecisionUnknownReviewer)
	serverCert := approvalCLIServerCertificate(t, root, rootKey)
	identity, err := NewMTLSReviewIdentity("review.example", map[string]Principal{
		approvalDecisionReviewer: {TenantID: resolved.TenantID, ActorID: "alice"},
	}, root)
	if err != nil {
		t.Fatal(err)
	}
	authority := &testReviewAuthority{a: resolved}
	handler, err := identity.Handler(authority, store)
	if err != nil {
		t.Fatal(err)
	}

	var calls atomic.Int32
	var mu sync.Mutex
	var requestBodies [][]byte
	wrapped := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
			http.Error(w, "request read failed", http.StatusBadRequest)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(raw))
		mu.Lock()
		requestBodies = append(requestBodies, append([]byte(nil), raw...))
		mu.Unlock()
		if calls.Add(1) == 1 {
			// Commit the real decision, then drop the successful receipt.
			committed := httptest.NewRecorder()
			handler.ServeHTTP(committed, r)
			if committed.Code != http.StatusOK {
				for k, values := range committed.Header() {
					for _, value := range values {
						w.Header().Add(k, value)
					}
				}
				w.WriteHeader(committed.Code)
				_, _ = io.Copy(w, committed.Body)
				return
			}
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, "private simulated commit acknowledgement loss")
			return
		}
		handler.ServeHTTP(w, r)
	})
	server := httptest.NewUnstartedServer(wrapped)
	roots := x509.NewCertPool()
	roots.AddCert(root)
	server.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs: roots, Certificates: []tls.Certificate{serverCert},
	}
	server.StartTLS()
	defer server.Close()

	invoke := func(cert tls.Certificate, reviewerURI, decisionID, outcome string) ([]byte, []byte, error) {
		t.Helper()
		dir := t.TempDir()
		write := func(name, label string, data []byte) string {
			t.Helper()
			path := filepath.Join(dir, name)
			if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: label, Bytes: data}), 0600); err != nil {
				t.Fatal(err)
			}
			return path
		}
		caPath := write("ca.pem", "CERTIFICATE", root.Raw)
		certPath := write("reviewer.pem", "CERTIFICATE", cert.Certificate[0])
		keyDER, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
		if err != nil {
			t.Fatal(err)
		}
		keyPath := write("reviewer.key", "PRIVATE KEY", keyDER)
		clear(keyDER)
		args := []string{
			"approval-decide",
			"--operation-id", resolved.OperationID,
			"--approval-id", pending.ID,
			"--decision-id", decisionID,
			"--outcome", outcome,
			"--expected-revision", "1",
			"--confirm", "DECIDE " + outcome + " " + resolved.OperationID + " " + pending.ID,
			"--url", server.URL + approvalDecisionCLIPath,
			"--ca-file", caPath, "--cert-file", certPath, "--key-file", keyPath,
			"--reviewer-spiffe", reviewerURI,
			"--server-spiffe", approvalCLIServerURI,
		}
		callCtx, callCancel := context.WithTimeout(ctx, 10*time.Second)
		defer callCancel()
		cmd := exec.CommandContext(callCtx, binary, args...)
		cmd.Env = []string{"HTTPS_PROXY=http://127.0.0.1:1", "NO_PROXY="}
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		err = cmd.Run()
		return stdout.Bytes(), stderr.Bytes(), err
	}

	stdout, stderr, err := invoke(reviewerCert, approvalDecisionReviewer, "decision-stable-001", "APPROVED")
	if err == nil || !bytes.Contains(stderr, []byte("UNKNOWN/HOLD")) || bytes.Contains(stderr, []byte("private simulated")) || len(stdout) != 0 {
		t.Fatalf("lost acknowledgement was not held safely: err=%v stderr=%s stdout=%s", err, stderr, stdout)
	}
	t.Log("ACP_APPROVAL_DECISION_CLI_ACK_LOSS_PASS committed=true response=unknown dispatch=false")

	stdout, stderr, err = invoke(reviewerCert, approvalDecisionReviewer, "decision-stable-001", "APPROVED")
	if err != nil {
		t.Fatalf("same-identity decision reconciliation failed: %v %s", err, stderr)
	}
	var got reviewReceipt
	if err := json.Unmarshal(stdout, &got); err != nil || got.ApprovalID != pending.ID ||
		got.Status != Approved || got.Revision != 2 || got.Revoked || got.ExpiresAt != expires.UTC().Format(time.RFC3339Nano) {
		t.Fatalf("unexpected durable decision receipt: %+v %v", got, err)
	}
	mu.Lock()
	if len(requestBodies) != 2 || !bytes.Equal(requestBodies[0], requestBodies[1]) {
		mu.Unlock()
		t.Fatalf("retry changed the decision request identity: %q", requestBodies)
	}
	mu.Unlock()
	t.Log("ACP_APPROVAL_DECISION_CLI_REPLAY_PASS same_decision_id=true same_revision=true dispatch=false")
	if authority.permission != DecidePermission || authority.p.ActorID != "alice" {
		t.Fatalf("Guard did not resolve the authenticated reviewer decision permission: %+v", authority)
	}

	// A changed outcome with the same decision ID is not a retry of the same
	// intent and must conflict without appending a second decision event.
	stdout, stderr, err = invoke(reviewerCert, approvalDecisionReviewer, "decision-stable-001", "REJECTED")
	if err == nil || !bytes.Contains(stderr, []byte("conflict")) || len(stdout) != 0 {
		t.Fatalf("same key with changed payload was not rejected: err=%v stderr=%s stdout=%s", err, stderr, stdout)
	}
	t.Log("ACP_APPROVAL_DECISION_CLI_CHANGED_PAYLOAD_REJECT_PASS dispatch=false")

	// A valid certificate with an unmapped reviewer identity cannot decide.
	stdout, stderr, err = invoke(unknownReviewerCert, approvalDecisionUnknownReviewer, "decision-unauthorized", "APPROVED")
	if err == nil || !bytes.Contains(stderr, []byte("reviewer identity unavailable")) || len(stdout) != 0 {
		t.Fatalf("unmapped reviewer was accepted: err=%v stderr=%s stdout=%s", err, stderr, stdout)
	}
	current, err := reader.Get(ctx, binding, pending.ID)
	if err != nil || current.Status != Approved || current.Revision != 2 || current.DecisionID != "decision-stable-001" {
		t.Fatalf("unauthorized reviewer changed approval: %+v %v", current, err)
	}
	var events int
	if err := readerDB.QueryRowContext(ctx, `SELECT count(*) FROM `+quoted+`.guard_approval_events WHERE tenant_id=$1 AND approval_id=$2`, binding.TenantID, pending.ID).Scan(&events); err != nil || events != 2 {
		t.Fatalf("decision event duplicated or unauthorized event appended: events=%d err=%v", events, err)
	}
	t.Log("ACP_APPROVAL_DECISION_CLI_UNAUTHORIZED_REJECT_PASS events=2 dispatch=false")
	t.Log("ACP_APPROVAL_DECISION_CLI_INTEROP_PASS events=2 permits=0 dispatch=false production=false")
}
