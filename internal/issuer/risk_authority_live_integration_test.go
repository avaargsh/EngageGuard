package issuer

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/avaargsh/EngageGuard/internal/riskauthority"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/stdlib"
)

// This test crosses the actual PostgreSQL Risk Authority store, its TLS 1.3
// mTLS HTTP server, and the production issuer-side MTLSCurrentRiskReader.
// Policy/evaluator keys are disposable fixtures; no Permit or provider effect
// is created by this test.
func TestPostgresRiskAuthorityMTLSReadAndRevoke(t *testing.T) {
	dsn := os.Getenv("GUARD_PG_DSN")
	if dsn == "" {
		t.Skip("requires disposable PostgreSQL")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	// Force a non-UTC decode location regardless of host/CI timezone. A valid
	// UTC-signed policy must survive database round-trip unchanged.
	db := stdlib.OpenDB(*cfg, stdlib.OptionAfterConnect(func(_ context.Context, conn *pgx.Conn) error {
		conn.TypeMap().RegisterType(&pgtype.Type{Name: "timestamptz", OID: pgtype.TimestamptzOID, Codec: &pgtype.TimestamptzCodec{ScanLocation: time.FixedZone("fixture-offset", -6*60*60)}})
		return nil
	}))
	db.SetMaxOpenConns(4)
	schema := fmt.Sprintf("risk_mtls_%d", time.Now().UnixNano())
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if _, err := db.ExecContext(cleanup, "DROP SCHEMA IF EXISTS \""+schema+"\" CASCADE"); err != nil {
			t.Error(err)
		}
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	}()

	store, err := riskauthority.NewPostgres(db, schema)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err := store.VerifySchema(ctx); err != nil {
		t.Fatal(err)
	}

	rootPublic, rootPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	evaluatorPublic, evaluatorPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	policyDocument := []byte("fixture policy artifact; evaluator signs the decision")
	policyDigest := sha256.Sum256(policyDocument)
	policy := riskauthority.PolicyManifest{
		SchemaVersion: riskauthority.PolicySchemaV1,
		TenantID:      riskReaderTenant, PolicyVersion: riskReaderPolicyVersion,
		PolicyDigest:       hex.EncodeToString(policyDigest[:]),
		EvaluatorSPIFFE:    "spiffe://platform.example/ns/tenant-a/sa/risk-evaluator",
		EvaluatorPublicKey: base64.StdEncoding.EncodeToString(evaluatorPublic),
		PolicyDocument:     policyDocument, NotBefore: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour),
	}
	policyBytes, err := json.Marshal(policy)
	if err != nil {
		t.Fatal(err)
	}
	signedPolicy := riskauthority.SignedPolicyManifest{
		Manifest:  policy,
		Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(rootPrivate, policyBytes)),
	}

	binding := riskReaderBinding()
	evidenceDigest := sha256.Sum256([]byte("independent evaluator evidence fixture"))
	assertion := riskauthority.EvaluationAssertion{
		SchemaVersion: riskauthority.EvaluationSchemaV1,
		AssertionID:   "11111111-1111-4111-8111-111111111111",
		TenantID:      binding.TenantID, OperationID: binding.OperationID,
		ActionHash: binding.ActionHash, PolicyVersion: binding.PolicyVersion,
		PolicyDigest: policy.PolicyDigest, EvidenceDigest: hex.EncodeToString(evidenceDigest[:]),
		Status: riskauthority.StatusAllow, IssuedAt: now.Add(-time.Second), ExpiresAt: now.Add(2 * time.Minute),
	}
	assertionBytes, err := json.Marshal(assertion)
	if err != nil {
		t.Fatal(err)
	}
	signedEvaluation := riskauthority.SignedEvaluation{
		Assertion: assertion,
		Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(evaluatorPrivate, assertionBytes)),
	}

	ca, caKey := riskReaderTestCA(t)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	serverCert := riskReaderTestLeaf(t, ca, caKey, riskReaderServerSPIFFE, x509.ExtKeyUsageServerAuth)
	adminCert := riskReaderTestLeaf(t, ca, caKey, "spiffe://platform.example/ns/risk-authority/sa/policy-admin", x509.ExtKeyUsageClientAuth)
	evaluatorCert := riskReaderTestLeaf(t, ca, caKey, "spiffe://platform.example/ns/tenant-a/sa/risk-evaluator", x509.ExtKeyUsageClientAuth)
	readerCert := riskReaderTestLeaf(t, ca, caKey, riskReaderClientSPIFFE, x509.ExtKeyUsageClientAuth)
	revokerCert := riskReaderTestLeaf(t, ca, caKey, "spiffe://platform.example/ns/tenant-a/sa/risk-revoker", x509.ExtKeyUsageClientAuth)

	service, err := riskauthority.NewService(riskauthority.Config{
		TrustDomain: "platform.example", PolicyRootPublicKey: rootPublic,
		MaxDecisionTTL: 5 * time.Minute, Now: time.Now,
	}, store)
	if err != nil {
		t.Fatal(err)
	}
	server, err := riskauthority.NewMTLSHTTPServer(
		"127.0.0.1:0", riskauthority.NewHandler(service), serverCert, roots, riskReaderServerSPIFFE,
	)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", server.Addr)
	if err != nil {
		t.Fatal(err)
	}
	serveErr := make(chan error, 1)
	go func() { serveErr <- server.ServeTLS(listener, "", "") }()
	defer func() {
		shutdown, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_ = server.Shutdown(shutdown)
		_ = listener.Close()
		select {
		case err := <-serveErr:
			if err != nil && !errors.Is(err, http.ErrServerClosed) {
				t.Errorf("Risk Authority server: %v", err)
			}
		default:
		}
	}()

	origin := "https://" + listener.Addr().String()
	clientFor := func(credential tls.Certificate) *http.Client {
		transport := &http.Transport{TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS13, RootCAs: roots.Clone(), Certificates: []tls.Certificate{credential},
		}}
		client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
		t.Cleanup(client.CloseIdleConnections)
		return client
	}
	post := func(client *http.Client, path string, payload any, wantStatus int) []byte {
		t.Helper()
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, origin+path, bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Accept", "application/json")
		request.Header.Set("Content-Type", "application/json")
		response, err := client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		body, err := io.ReadAll(io.LimitReader(response.Body, 32<<10))
		if err != nil {
			t.Fatal(err)
		}
		if response.StatusCode != wantStatus {
			t.Fatalf("%s status=%d want=%d body=%s", path, response.StatusCode, wantStatus, body)
		}
		return body
	}

	post(clientFor(adminCert), riskauthority.PolicyRegisterPath, signedPolicy, http.StatusCreated)
	post(clientFor(evaluatorCert), riskauthority.EvaluatePath, signedEvaluation, http.StatusCreated)

	reader, err := NewMTLSCurrentRiskReader(RiskReaderConfig{
		Origin: origin, ExpectedServerSPIFFE: riskReaderServerSPIFFE,
		ExpectedClientSPIFFE: riskReaderClientSPIFFE, TenantID: riskReaderTenant,
		Roots: roots, Credential: readerCert,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer reader.CloseIdleConnections()
	reviewBinding := ReviewBinding{
		TenantID: binding.TenantID, OperationID: binding.OperationID,
		ActionHash: binding.ActionHash, PolicyVersion: binding.PolicyVersion,
	}
	revision := "risk-" + assertion.AssertionID
	evidence, err := reader.ReadCurrentRisk(ctx, reviewBinding, revision)
	if err != nil {
		t.Fatalf("live mTLS Risk Authority read: %v", err)
	}
	if evidence.DecisionID != assertion.AssertionID || evidence.Revision != revision ||
		evidence.PolicyDigest != policy.PolicyDigest || evidence.EvidenceDigest != assertion.EvidenceDigest ||
		evidence.RevocationEpoch != 1 || evidence.Status != RiskAllowed || evidence.Revoked ||
		evidence.Binding != reviewBinding {
		t.Fatalf("live Risk Authority evidence mismatch: %+v", evidence)
	}

	revoke := riskauthority.RevokeRequest{
		SchemaVersion: riskauthority.RevokeRequestSchemaV1,
		TenantID:      riskReaderTenant, DecisionID: assertion.AssertionID,
		ExpectedRevision: revision, ReasonDigest: strings.Repeat("c", 64),
	}
	post(clientFor(revokerCert), riskauthority.RevokePath, revoke, http.StatusOK)
	if _, err := reader.ReadCurrentRisk(ctx, reviewBinding, revision); !errors.Is(err, ErrDenied) {
		t.Fatalf("revoked live Risk Authority decision was not denied: %v", err)
	}
	decision, err := service.ReadCurrent(ctx, riskauthority.WorkloadIdentity{
		SPIFFEID: "spiffe://platform.example/ns/tenant-a/sa/guard-risk-reader",
		TenantID: riskReaderTenant, Role: riskauthority.RoleRiskReader,
	}, riskauthority.ReadRequest{
		SchemaVersion: riskauthority.ReadRequestSchemaV1, TenantID: riskReaderTenant,
		OperationID: binding.OperationID, ActionHash: binding.ActionHash,
		PolicyVersion: binding.PolicyVersion, ExpectedRevision: revision,
	})
	if err != nil || !decision.Revoked || decision.RevocationEpoch != 2 {
		t.Fatalf("durable revocation epoch=%d revoked=%t err=%v", decision.RevocationEpoch, decision.Revoked, err)
	}
	t.Log("RISK_AUTHORITY_POSTGRES_MTLS_READ_REVOKE_PASS policy_signed=true evaluator_signed=true pg_persisted=true mTLS_reader=true revocation_epoch=2 permit=false provider_effect=false")
}
