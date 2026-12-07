package admission

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/avaargsh/EngageGuard/internal/acceptance/postgres"
	"github.com/avaargsh/EngageGuard/internal/action"
)

// Stateless fixture: network requests may be handled by different goroutines.
type liveBoundVerifierFixture struct {
	err error
}

func (f liveBoundVerifierFixture) VerifySubmission(_ context.Context, _ Principal, _ action.ActionSubmission) error {
	return f.err
}

func TestLiveBoundAdmissionCandidate(t *testing.T) {
	schema, writerRole, readerRole, admin, writer, reader := isolatedBoundAdmissionPostgres(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	adapter, err := postgres.NewOriginalIdentityCandidateWriter(writer, schema, writerRole, readerRole)
	if err != nil {
		t.Fatal(err)
	}
	source, err := postgres.NewOriginalIdentityCandidateReader(reader, schema, writerRole, readerRole)
	if err != nil {
		t.Fatal(err)
	}
	serverCA, serverKey, serverRoots := newTestTransportCA(t)
	serverCert := newTestTLSLeaf(t, serverCA, serverKey, false, "")
	clientCA, clientKey, clientRoots := newTestTransportCA(t)
	clientCert := newTestTLSLeaf(t, clientCA, clientKey, true, runtimeSPIFFE)
	foreignCA, foreignKey, _ := newTestTransportCA(t)
	foreignCert := newTestTLSLeaf(t, foreignCA, foreignKey, true, runtimeSPIFFE)
	clientRoots.AddCert(foreignCA)
	p := boundRuntime()
	resolver, err := NewSPIFFEMTLSResolver("platform.example", map[string]Principal{runtimeSPIFFE: p}, clientCA)
	if err != nil {
		t.Fatal(err)
	}
	// Only the test uses this opt-in transport; the existing production
	// server constructor remains unchanged. RunVerifier is a fixture.
	handler := newBoundAdmissionCandidateHandler(resolver, liveBoundVerifierFixture{}, adapter)
	start := func(h http.Handler) string {
		t.Helper()
		server, err := newVerifiedGuardMTLSHTTPServer("127.0.0.1:0", h, serverCert, clientRoots)
		if err != nil {
			t.Fatal(err)
		}
		ln, err := net.Listen("tcp", server.Addr)
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- server.ServeTLS(ln, "", "") }()
		t.Cleanup(func() {
			_ = server.Close()
			if err := <-done; err != http.ErrServerClosed {
				t.Errorf("candidate listener: %v", err)
			}
		})
		return "https://" + ln.Addr().String() + "/v1/action-submissions"
	}
	endpoint := start(handler)
	request := func(url string, cert tls.Certificate, body string, want int) map[string]string {
		t.Helper()
		transport := &http.Transport{TLSClientConfig: &tls.Config{
			RootCAs: serverRoots, Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13,
		}}
		defer transport.CloseIdleConnections()
		client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Idempotency-Key", "live-bound-key")
		req.Header.Set("X-Tenant-ID", "forged")
		req.Header.Set("X-Actor-ID", "forged")
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		raw, err := io.ReadAll(io.LimitReader(res.Body, 4096))
		if err != nil || res.StatusCode != want || res.TLS == nil || res.TLS.Version != tls.VersionTLS13 {
			t.Fatalf("live response %d want %d: %s %v", res.StatusCode, want, raw, err)
		}
		if want != http.StatusCreated && want != http.StatusOK {
			return nil
		}
		var receipt map[string]string
		if err := json.Unmarshal(raw, &receipt); err != nil || len(receipt) != 2 || receipt["status"] != "ACCEPTED" || receipt["operation_id"] == "" {
			t.Fatalf("invalid receipt %s: %v", raw, err)
		}
		return receipt
	}
	first := request(endpoint, clientCert, goodBody(), http.StatusCreated)
	replay := request(endpoint, clientCert, goodBody(), http.StatusOK)
	if first["operation_id"] != replay["operation_id"] {
		t.Fatal("replay created a different operation")
	}
	request(endpoint, foreignCert, goodBody(), http.StatusUnauthorized)
	request(endpoint, clientCert, strings.Replace(goodBody(), "docs/a.txt", "docs/b.txt", 1), http.StatusConflict)
	rebound := p
	rebound.WorkloadID = "changed-workload"
	changedResolver, err := NewSPIFFEMTLSResolver("platform.example", map[string]Principal{runtimeSPIFFE: rebound}, clientCA)
	if err != nil {
		t.Fatal(err)
	}
	request(start(newBoundAdmissionCandidateHandler(changedResolver, liveBoundVerifierFixture{}, adapter)), clientCert, goodBody(), http.StatusConflict)
	request(start(newBoundAdmissionCandidateHandler(resolver, liveBoundVerifierFixture{err: ErrForbidden}, adapter)), clientCert, goodBody(), http.StatusForbidden)
	got, identity, err := source.ReadOriginalIdentity(ctx, p.TenantID, first["operation_id"])
	pin := sha256.Sum256(clientCA.Raw)
	digest, digestErr := action.SubmissionDigest([]byte(goodBody()))
	wantIdentity := postgres.OriginalRuntimeIdentity{
		SchemaVersion: "guard.original-runtime-identity.v1", TenantID: p.TenantID, SubjectID: p.SubjectID,
		ActorID: p.ActorID, WorkloadID: p.WorkloadID, ServiceID: p.ServiceID,
		SPIFFEID: runtimeSPIFFE, TrustRootSHA256: hex.EncodeToString(pin[:]),
	}
	if err != nil || digestErr != nil || identity != wantIdentity || string(got.Raw) != goodBody() ||
		got.Operation.OperationID != first["operation_id"] || got.Operation.TenantID != p.TenantID ||
		got.Operation.SubmissionKey != "live-bound-key" || got.Operation.SubmissionDigest != digest {
		t.Fatalf("recovered evidence mismatch: %+v %+v %v %v", got.Operation, identity, err, digestErr)
	}
	var ops, snapshots, identities, events, permits int
	if err := admin.QueryRowContext(ctx, `SELECT
		(SELECT count(*) FROM guard_action_operations),
		(SELECT count(*) FROM guard_accepted_submission_snapshots),
		(SELECT count(*) FROM guard_original_runtime_identities),
		(SELECT count(*) FROM guard_outbox_events),
		(SELECT count(*) FROM guard_permits)`).Scan(&ops, &snapshots, &identities, &events, &permits); err != nil {
		t.Fatal(err)
	}
	if ops != 1 || snapshots != 1 || identities != 1 || events != 1 || permits != 0 {
		t.Fatalf("unexpected durable counts: %d %d %d %d %d", ops, snapshots, identities, events, permits)
	}
	t.Log("GUARD_BOUND_ADMISSION_LIVE_CANDIDATE_PASS tls=real postgres=real reader=attested replay=exact foreign_root=denied changed_bytes=denied rebound=denied run=fixture operations=1 permits=0 production=false")
}
