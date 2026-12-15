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
	"net/http/httptest"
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
	start := func(t *testing.T, h http.Handler) string {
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
	endpoint := start(t, handler)
	request := func(t *testing.T, url string, cert tls.Certificate, body, key string, want int) map[string]string {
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
		req.Header.Set("Idempotency-Key", key)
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
	first := request(t, endpoint, clientCert, goodBody(), "live-bound-key", http.StatusCreated)
	replay := request(t, endpoint, clientCert, goodBody(), "live-bound-key", http.StatusOK)
	if first["operation_id"] != replay["operation_id"] {
		t.Fatal("replay created a different operation")
	}
	request(t, endpoint, foreignCert, goodBody(), "live-bound-key", http.StatusUnauthorized)
	request(t, endpoint, clientCert, strings.Replace(goodBody(), "docs/a.txt", "docs/b.txt", 1), "live-bound-key", http.StatusConflict)
	rebound := p
	rebound.WorkloadID = "changed-workload"
	changedResolver, err := NewSPIFFEMTLSResolver("platform.example", map[string]Principal{runtimeSPIFFE: rebound}, clientCA)
	if err != nil {
		t.Fatal(err)
	}
	request(t, start(t, newBoundAdmissionCandidateHandler(changedResolver, liveBoundVerifierFixture{}, adapter)), clientCert, goodBody(), "live-bound-key", http.StatusConflict)
	request(t, start(t, newBoundAdmissionCandidateHandler(resolver, liveBoundVerifierFixture{err: ErrForbidden}, adapter)), clientCert, goodBody(), "live-bound-key", http.StatusForbidden)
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
	t.Run("http_response_loss", func(t *testing.T) {
		const lostKey = "live-bound-lost-response"
		// Buffer the real handler response, then abort the actual network
		// connection before sending any HTTP status or body to the client.
		// The handler's real database commit has already returned here.
		captured := make(chan *httptest.ResponseRecorder, 1)
		dropEndpoint := start(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, r)
			select {
			case captured <- rec:
			default:
			}
			panic(http.ErrAbortHandler)
		}))
		transport := &http.Transport{
			DisableKeepAlives: true,
			TLSClientConfig: &tls.Config{
				RootCAs: serverRoots, Certificates: []tls.Certificate{clientCert},
				MinVersion: tls.VersionTLS13, NextProtos: []string{"http/1.1"},
			},
		}
		defer transport.CloseIdleConnections()
		client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, dropEndpoint, strings.NewReader(goodBody()))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Idempotency-Key", lostKey)
		res, err := client.Do(req)
		if res != nil {
			_ = res.Body.Close()
			t.Fatalf("client received HTTP response instead of connection loss: %d", res.StatusCode)
		}
		if err == nil || ctx.Err() != nil {
			t.Fatalf("expected network response loss, not a canceled test: %v", err)
		}
		if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
			t.Fatalf("client timed out rather than observing the aborted connection: %v", err)
		}
		var rec *httptest.ResponseRecorder
		select {
		case rec = <-captured:
		case <-ctx.Done():
			t.Fatal("no completed handler receipt before network loss")
		}
		var lost map[string]string
		if err := json.Unmarshal(rec.Body.Bytes(), &lost); err != nil || rec.Code != http.StatusCreated ||
			len(lost) != 2 || lost["status"] != "ACCEPTED" || lost["operation_id"] == "" {
			t.Fatalf("handler did not complete a new acceptance before loss: %d %s %v", rec.Code, rec.Body, err)
		}
		before, beforeIdentity, err := source.ReadOriginalIdentity(ctx, p.TenantID, lost["operation_id"])
		if err != nil || before.Operation.SubmissionKey != lostKey || before.Operation.SubmissionDigest != digest ||
			string(before.Raw) != goodBody() || beforeIdentity != wantIdentity {
			t.Fatalf("independent reader did not observe committed identity before retry: %+v %+v %v", before.Operation, beforeIdentity, err)
		}
		// Recreate the in-process adapter and listener, but do not call this
		// a process restart or a database COMMIT acknowledgement loss.
		recreated, err := postgres.NewOriginalIdentityCandidateWriter(writer, schema, writerRole, readerRole)
		if err != nil {
			t.Fatal(err)
		}
		retryEndpoint := start(t, newBoundAdmissionCandidateHandler(resolver, liveBoundVerifierFixture{}, recreated))
		recovered := request(t, retryEndpoint, clientCert, goodBody(), lostKey, http.StatusOK)
		if recovered["operation_id"] != lost["operation_id"] {
			t.Fatal("response-loss retry returned a different operation")
		}
		request(t, start(t, newBoundAdmissionCandidateHandler(resolver, liveBoundVerifierFixture{err: ErrForbidden}, recreated)),
			clientCert, goodBody(), lostKey, http.StatusForbidden)
		var actualOps, actualSnapshots, actualIdentities, actualEvents, actualPermits int
		if err := admin.QueryRowContext(ctx, `SELECT
			(SELECT count(*) FROM guard_action_operations),
			(SELECT count(*) FROM guard_accepted_submission_snapshots),
			(SELECT count(*) FROM guard_original_runtime_identities),
			(SELECT count(*) FROM guard_outbox_events),
			(SELECT count(*) FROM guard_permits)`).Scan(&actualOps, &actualSnapshots, &actualIdentities, &actualEvents, &actualPermits); err != nil {
			t.Fatal(err)
		}
		if actualOps != 2 || actualSnapshots != 2 || actualIdentities != 2 || actualEvents != 2 || actualPermits != 0 {
			t.Fatalf("response loss duplicated durable records: %d %d %d %d %d", actualOps, actualSnapshots, actualIdentities, actualEvents, actualPermits)
		}
		t.Log("GUARD_BOUND_ADMISSION_HTTP_ACK_LOSS_CANDIDATE_PASS tls=real response=lost commit_observed_before_retry=true replay=exact run_reverified=denied new_records=1 permits=0 db_commit_ack_loss=false production=false")
	})
}
