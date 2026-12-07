package admission

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/avaargsh/EngageGuard/internal/acceptance/postgres"
	"github.com/avaargsh/EngageGuard/internal/action"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

// The external controller must provision the candidate ledger exactly once
// and keep it, the original client credential and the receipt file across
// verified/revoked invocations. No admin credentials reach this driver.
type composedBoundFixture struct {
	WriterDSN, ReaderDSN, Schema, WriterRole, ReaderRole string
	ClientCA, ClientCert, ClientKey                      string
}

func readComposedBoundFixture(t *testing.T, path string) composedBoundFixture {
	t.Helper()
	var fixture composedBoundFixture
	info, err := os.Lstat(path)
	if err != nil || !filepath.IsAbs(path) || !info.Mode().IsRegular() ||
		info.Mode().Perm() != 0600 || info.Size() > 16384 {
		t.Fatal("invalid private composed admission fixture")
	}
	raw, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(raw, &fixture) != nil {
		t.Fatal("composed admission fixture unavailable")
	}
	return fixture
}

func openComposedBoundPool(t *testing.T, ctx context.Context, dsn, role, schema string) (*sql.DB, string) {
	t.Helper()
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil || cfg.Host != "127.0.0.1" || cfg.TLSConfig != nil || len(cfg.Fallbacks) != 0 ||
		cfg.User != role || !strings.HasPrefix(cfg.Database, "guard_bound_ci_") ||
		schema != "guard_bound" {
		t.Fatal("composed admission requires restricted isolated database")
	}
	cfg.RuntimeParams["search_path"] = schema
	pool := stdlib.OpenDB(*cfg)
	t.Cleanup(func() { _ = pool.Close() })
	var session, current, database string
	if err := pool.QueryRowContext(ctx, "SELECT session_user,current_user,current_database()").Scan(&session, &current, &database); err != nil ||
		session != role || current != role || database != cfg.Database {
		t.Fatal("independent database LOGIN not established")
	}
	return pool, database
}

// The real composed verifier is passed directly to the bound HTTP handler.
// The incoming Runtime certificate and its mapping are test fixtures, not
// a deployment identity registry. External authority clients remain real.
func qualifyLiveComposedBoundAdmission(t *testing.T, verifier *ComposedRunVerifier, principal Principal, submission action.ActionSubmission, phase, configPath string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	cfg := readComposedBoundFixture(t, configPath)
	if cfg.WriterRole == cfg.ReaderRole || !strings.HasPrefix(cfg.WriterRole, "guard_bound_writer_") ||
		!strings.HasPrefix(cfg.ReaderRole, "guard_bound_reader_") {
		t.Fatal("independent dedicated writer and reader roles required")
	}
	writer, writerDB := openComposedBoundPool(t, ctx, cfg.WriterDSN, cfg.WriterRole, cfg.Schema)
	reader, readerDB := openComposedBoundPool(t, ctx, cfg.ReaderDSN, cfg.ReaderRole, cfg.Schema)
	if writerDB != readerDB {
		t.Fatal("writer and reader must share the same durable ledger")
	}
	adapter, err := postgres.NewOriginalIdentityCandidateWriter(writer, cfg.Schema, cfg.WriterRole, cfg.ReaderRole)
	if err != nil {
		t.Fatal(err)
	}
	source, err := postgres.NewOriginalIdentityCandidateReader(reader, cfg.Schema, cfg.WriterRole, cfg.ReaderRole)
	if err != nil {
		t.Fatal(err)
	}
	caPEM, err := os.ReadFile(cfg.ClientCA)
	block, rest := pem.Decode(caPEM)
	if err != nil || block == nil || block.Type != "CERTIFICATE" || len(strings.TrimSpace(string(rest))) != 0 {
		t.Fatal("exactly one incoming Runtime CA required")
	}
	clientCA, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !clientCA.IsCA {
		t.Fatal("invalid incoming Runtime CA")
	}
	clientRoots := x509.NewCertPool()
	clientRoots.AddCert(clientCA)
	clientCert, err := tls.LoadX509KeyPair(cfg.ClientCert, cfg.ClientKey)
	if err != nil {
		t.Fatal("incoming Runtime credential unavailable")
	}
	resolver, err := NewSPIFFEMTLSResolver("platform.example", map[string]Principal{runtimeSPIFFE: principal}, clientCA)
	if err != nil {
		t.Fatal(err)
	}
	serverCA, serverKey, roots := newTestTransportCA(t)
	serverCert := newTestTLSLeaf(t, serverCA, serverKey, false, "")
	server, err := newVerifiedGuardMTLSHTTPServer("127.0.0.1:0", newBoundAdmissionCandidateHandler(resolver, verifier, adapter), serverCert, clientRoots)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", server.Addr)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- server.ServeTLS(listener, "", "") }()
	t.Cleanup(func() {
		_ = server.Close()
		if err := <-done; !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("bound authority listener: %v", err)
		}
	})
	transport := &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs: roots, Certificates: []tls.Certificate{clientCert}, MinVersion: tls.VersionTLS13,
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 15 * time.Second}
	body, err := json.Marshal(submission)
	if err != nil {
		t.Fatal(err)
	}
	const key = "composed-original-key"
	request := func(raw []byte, idempotencyKey string, want int) string {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+listener.Addr().String()+"/v1/action-submissions", strings.NewReader(string(raw)))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Idempotency-Key", idempotencyKey)
		req.Header.Set("X-Tenant-ID", "forged")
		req.Header.Set("X-Actor-ID", "forged")
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		data, err := io.ReadAll(io.LimitReader(res.Body, 4096))
		if err != nil || res.StatusCode != want || res.TLS == nil || res.TLS.Version != tls.VersionTLS13 {
			t.Fatalf("bound authority response status=%d want=%d body=%s err=%v", res.StatusCode, want, data, err)
		}
		if want != http.StatusCreated && want != http.StatusOK {
			return ""
		}
		var receipt map[string]string
		if json.Unmarshal(data, &receipt) != nil || len(receipt) != 2 || receipt["status"] != "ACCEPTED" ||
			!acceptedOperationID(receipt["operation_id"]) {
			t.Fatal("invalid accepted receipt")
		}
		return receipt["operation_id"]
	}
	pin := sha256.Sum256(clientCA.Raw)
	digest, err := action.SubmissionDigest(body)
	if err != nil {
		t.Fatal(err)
	}
	wantIdentity := postgres.OriginalRuntimeIdentity{
		SchemaVersion: "guard.original-runtime-identity.v1", TenantID: principal.TenantID,
		SubjectID: principal.SubjectID, ActorID: principal.ActorID, WorkloadID: principal.WorkloadID,
		ServiceID: principal.ServiceID, SPIFFEID: runtimeSPIFFE, TrustRootSHA256: hex.EncodeToString(pin[:]),
	}
	verify := func(id string) {
		t.Helper()
		got, identity, err := source.ReadOriginalIdentity(ctx, principal.TenantID, id)
		if err != nil || got.Operation.OperationID != id || got.Operation.TenantID != principal.TenantID ||
			got.Operation.SubmissionKey != key || got.Operation.SubmissionDigest != digest ||
			got.Operation.Status != "ACCEPTED" || string(got.Raw) != string(body) || identity != wantIdentity {
			t.Fatal("attested reader failed exact original identity recovery")
		}
		var ops, snapshots, identities int
		if err := reader.QueryRowContext(ctx, `SELECT
			(SELECT count(*) FROM guard_action_operations),
			(SELECT count(*) FROM guard_accepted_submission_snapshots),
			(SELECT count(*) FROM guard_original_runtime_identities)`).Scan(&ops, &snapshots, &identities); err != nil ||
			ops != 1 || snapshots != 1 || identities != 1 {
			t.Fatalf("unexpected reader-visible ledger counts: %d %d %d %v", ops, snapshots, identities, err)
		}
	}
	receiptPath := configPath + ".operation"
	switch phase {
	case "verified":
		id := request(body, key, http.StatusCreated)
		if replay := request(body, key, http.StatusOK); replay != id {
			t.Fatal("same-key replay changed operation")
		}
		bad := submission
		bad.PlanHash = strings.Repeat("f", 64)
		if bad.PlanHash == submission.PlanHash {
			bad.PlanHash = strings.Repeat("e", 64)
		}
		badBody, err := json.Marshal(bad)
		if err != nil {
			t.Fatal(err)
		}
		request(badBody, "forged-plan-key", http.StatusForbidden)
		verify(id)
		file, err := os.OpenFile(receiptPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			t.Fatal("cannot publish unique original operation receipt")
		}
		_, writeErr := file.WriteString(id)
		closeErr := file.Close()
		if writeErr != nil || closeErr != nil {
			t.Fatal("cannot persist original operation selector")
		}
		t.Logf("GUARD_LIVE_BOUND_AUTHORITY_CANDIDATE_PASS phase=verified run=%s operation=%s tls=real verifier=live records=1 principal=fixture production=false", submission.RunID, id)
	case "revoked":
		raw, err := os.ReadFile(receiptPath)
		id := string(raw)
		if err != nil || !acceptedOperationID(id) {
			t.Fatal("missing original verified-phase operation")
		}
		verify(id)
		request(body, key, http.StatusForbidden)
		request(body, "revoked-fresh-key", http.StatusForbidden)
		verify(id)
		t.Logf("GUARD_LIVE_BOUND_AUTHORITY_CANDIDATE_PASS phase=revoked run=%s operation=%s replay=denied fresh=denied original_preserved=true records=1 production=false", submission.RunID, id)
	default:
		t.Fatal("bound admission phase must be verified or revoked")
	}
}

func acceptedOperationID(id string) bool {
	return canonicalSafetyRunID.MatchString(id)
}
