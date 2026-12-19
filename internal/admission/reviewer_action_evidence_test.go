package admission

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/avaargsh/EngageGuard/internal/acceptance/postgres"
	"github.com/avaargsh/EngageGuard/internal/action"
)

const reviewerEvidenceTestPeer = "spiffe://reviewer.test/ns/acp/sa/authority"

func reviewerActionEvidenceFixture(t *testing.T) (ReviewerActionEvidenceRequest, *reviewAcceptedStub, *reviewResolvedStub) {
	t.Helper()
	submission := action.ActionSubmission{
		SchemaVersion: "action-submission.v1",
		RunID:         "run", DecisionID: "decision", PlanID: "plan",
		PlanHash: strings.Repeat("a", 64), StepID: "step",
		Capability:  action.ActionCapabilitySelector{ID: "sre.metrics.read", Version: "1.0.0"},
		ResourceRef: "resource", Arguments: json.RawMessage(`{"name":"metric"}`),
	}
	raw, err := json.Marshal(submission)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := action.SubmissionDigest(raw)
	if err != nil {
		t.Fatal(err)
	}
	const operationID = "11111111-1111-4111-8111-111111111111"
	accepted := &reviewAcceptedStub{value: postgres.AcceptedSubmission{
		Operation: postgres.Operation{TenantID: "tenant-a", OperationID: operationID, Status: "ACCEPTED", SubmissionDigest: digest},
		Raw:       raw,
	}}
	resolved := action.ActionRequest{
		SchemaVersion: "action-request.v1",
		TenantID:      "tenant-a", SubjectID: "subject", ActorID: "requester", WorkloadID: "runtime", AgentID: "agent",
		RunID: submission.RunID, DecisionID: submission.DecisionID, PlanID: submission.PlanID,
		PlanHash: submission.PlanHash, StepID: submission.StepID, OperationID: operationID,
		Capability:  action.ActionCapabilityRef{ID: submission.Capability.ID, Version: submission.Capability.Version, ContractSHA256: strings.Repeat("b", 64)},
		ResourceRef: submission.ResourceRef, Arguments: submission.Arguments,
		ToolBindingDigest: strings.Repeat("c", 64), PolicyVersion: "policy-1", Audience: "executor",
	}
	hash, err := action.ActionHash(resolved)
	if err != nil {
		t.Fatal(err)
	}
	request := ReviewerActionEvidenceRequest{
		SchemaVersion:   ReviewerActionEvidenceSchema,
		RequestID:       "22222222-2222-4222-8222-222222222222",
		Challenge:       strings.Repeat("d", 32),
		IssuerPrincipal: "issuer-1",
		Intent: ReviewerActionEvidenceIntent{
			TenantID: "tenant-a", ProjectID: "project-a", PrincipalID: "recipient-1", ClientID: "client-a",
			OperationID: operationID, ActionHash: hash, Permission: "approval.decide",
			PolicyRevision: "policy-1", Command: "issue",
			ExpiresAt: time.Now().UTC().Truncate(time.Microsecond).Add(5 * time.Minute),
		},
	}
	return request, accepted, &reviewResolvedStub{value: resolved}
}

func TestReviewerActionEvidenceResolverBindsAcceptedActionAndFreshSource(t *testing.T) {
	request, accepted, resolved := reviewerActionEvidenceFixture(t)
	resolver, err := NewReviewerActionEvidenceResolver(accepted, resolved)
	if err != nil {
		t.Fatal(err)
	}
	before := time.Now()
	receipt, err := resolver.ResolveReviewerActionEvidence(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	if receipt.Status != "VERIFIED" || receipt.Request != request {
		t.Fatalf("receipt did not bind the exact request: %+v", receipt)
	}
	if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(receipt.SourceDigest) {
		t.Fatalf("invalid source digest: %q", receipt.SourceDigest)
	}
	if !receipt.ExpiresAt.After(before) || receipt.ExpiresAt.After(before.Add(2*time.Minute)) {
		t.Fatalf("evidence expiry outside short freshness window: %s", receipt.ExpiresAt)
	}
	if resolved.calls != 2 {
		t.Fatalf("action source must be re-resolved after the first read, calls=%d", resolved.calls)
	}
}

func TestReviewerActionEvidenceResolverRejectsUnboundOrStaleEvidence(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*ReviewerActionEvidenceRequest, *reviewAcceptedStub, *reviewResolvedStub)
		want   error
	}{
		{"wrong tenant", func(q *ReviewerActionEvidenceRequest, _ *reviewAcceptedStub, _ *reviewResolvedStub) {
			q.Intent.TenantID = "tenant-b"
		}, ErrReviewerActionEvidenceDenied},
		{"wrong action hash", func(q *ReviewerActionEvidenceRequest, _ *reviewAcceptedStub, _ *reviewResolvedStub) {
			q.Intent.ActionHash = strings.Repeat("e", 64)
		}, ErrReviewerActionEvidenceDenied},
		{"wrong policy with correct hash", func(q *ReviewerActionEvidenceRequest, _ *reviewAcceptedStub, _ *reviewResolvedStub) {
			q.Intent.PolicyRevision = "different-policy"
		}, ErrReviewerActionEvidenceDenied},
		{"wrong operation", func(q *ReviewerActionEvidenceRequest, _ *reviewAcceptedStub, _ *reviewResolvedStub) {
			q.Intent.OperationID = "33333333-3333-4333-8333-333333333333"
		}, ErrReviewerActionEvidenceDenied},
		{"not accepted", func(_ *ReviewerActionEvidenceRequest, s *reviewAcceptedStub, _ *reviewResolvedStub) {
			s.value.Operation.Status = "PENDING"
		}, ErrReviewerActionEvidenceDenied},
		{"corrupt accepted digest", func(_ *ReviewerActionEvidenceRequest, s *reviewAcceptedStub, _ *reviewResolvedStub) {
			s.value.Operation.SubmissionDigest = strings.Repeat("0", 64)
		}, ErrReviewerActionEvidenceDenied},
		{"resolved action drift", func(_ *ReviewerActionEvidenceRequest, _ *reviewAcceptedStub, r *reviewResolvedStub) { r.drift = true }, ErrReviewerActionEvidenceDenied},
		{"resolver unavailable", func(_ *ReviewerActionEvidenceRequest, _ *reviewAcceptedStub, r *reviewResolvedStub) {
			r.err = errors.New("source unavailable")
		}, ErrReviewerActionEvidenceUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request, accepted, resolved := reviewerActionEvidenceFixture(t)
			tc.change(&request, accepted, resolved)
			resolver, err := NewReviewerActionEvidenceResolver(accepted, resolved)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := resolver.ResolveReviewerActionEvidence(context.Background(), request); !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}

func reviewerActionEvidenceTLS(peer string) *tls.ConnectionState {
	uri, _ := url.Parse(peer)
	now := time.Now()
	leaf := &x509.Certificate{
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Minute),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs:        []*url.URL{uri},
	}
	root := &x509.Certificate{IsCA: true}
	return &tls.ConnectionState{
		HandshakeComplete: true, Version: tls.VersionTLS13,
		PeerCertificates: []*x509.Certificate{leaf},
		VerifiedChains:   [][]*x509.Certificate{{leaf, root}},
	}
}

func TestReviewerActionEvidenceHandlerRequiresPinnedACPIdentityAndCanonicalRequest(t *testing.T) {
	request, accepted, resolved := reviewerActionEvidenceFixture(t)
	resolver, err := NewReviewerActionEvidenceResolver(accepted, resolved)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := NewReviewerActionEvidenceHandler(resolver, reviewerEvidenceTestPeer, "tenant-a")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	call := func(peer string, body []byte, method, target string, headers map[string]string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, target, strings.NewReader(string(body)))
		req.TLS = reviewerActionEvidenceTLS(peer)
		for key, value := range headers {
			req.Header.Set(key, value)
		}
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, req)
		return res
	}
	valid := call(reviewerEvidenceTestPeer, raw, http.MethodPost, ReviewerActionEvidencePath, map[string]string{"Content-Type": "application/json"})
	if valid.Code != http.StatusOK {
		t.Fatalf("valid pinned mTLS request rejected: status=%d body=%s", valid.Code, valid.Body.String())
	}
	wrongPeer := call("spiffe://reviewer.test/ns/acp/sa/other", raw, http.MethodPost, ReviewerActionEvidencePath, map[string]string{"Content-Type": "application/json"})
	if wrongPeer.Code != http.StatusUnauthorized {
		t.Fatalf("wrong ACP workload identity accepted: %d", wrongPeer.Code)
	}
	noncanonical := call(reviewerEvidenceTestPeer, append([]byte(" "), raw...), http.MethodPost, ReviewerActionEvidencePath, map[string]string{"Content-Type": "application/json"})
	if noncanonical.Code != http.StatusBadRequest {
		t.Fatalf("noncanonical JSON accepted: %d", noncanonical.Code)
	}
	forbiddenHeader := call(reviewerEvidenceTestPeer, raw, http.MethodPost, ReviewerActionEvidencePath, map[string]string{
		"Content-Type": "application/json", "Authorization": "Bearer caller-token",
	})
	if forbiddenHeader.Code != http.StatusBadRequest {
		t.Fatalf("caller bearer token accepted on mTLS authority route: %d", forbiddenHeader.Code)
	}
	wrongPath := call(reviewerEvidenceTestPeer, raw, http.MethodPost, ReviewerActionEvidencePath+"?tenant=other", map[string]string{"Content-Type": "application/json"})
	if wrongPath.Code != http.StatusNotFound {
		t.Fatalf("query-bearing target accepted: %d", wrongPath.Code)
	}
	wrongMethod := call(reviewerEvidenceTestPeer, raw, http.MethodGet, ReviewerActionEvidencePath, map[string]string{"Content-Type": "application/json"})
	if wrongMethod.Code != http.StatusMethodNotAllowed {
		t.Fatalf("non-POST request accepted: %d", wrongMethod.Code)
	}
}

func TestReviewerActionEvidenceHandlerRejectsMissingTLSState(t *testing.T) {
	request, accepted, resolved := reviewerActionEvidenceFixture(t)
	resolver, err := NewReviewerActionEvidenceResolver(accepted, resolved)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := NewReviewerActionEvidenceHandler(resolver, reviewerEvidenceTestPeer, "tenant-a")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(request)
	req := httptest.NewRequest(http.MethodPost, ReviewerActionEvidencePath, strings.NewReader(string(raw)))
	req.Header.Set("Content-Type", "application/json")
	res := httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != http.StatusUnauthorized {
		t.Fatalf("request without verified TLS was accepted: %d", res.Code)
	}
}

func TestReviewerActionEvidenceMTLSServerUsesDedicatedTLS13AndPinnedACPIdentity(t *testing.T) {
	request, accepted, resolved := reviewerActionEvidenceFixture(t)
	resolver, err := NewReviewerActionEvidenceResolver(accepted, resolved)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := NewReviewerActionEvidenceHandler(resolver, reviewerEvidenceTestPeer, "tenant-a")
	if err != nil {
		t.Fatal(err)
	}
	serverCA, serverKey, serverRoots := newTestTransportCA(t)
	serverCert := newTestTLSLeaf(t, serverCA, serverKey, false, "")
	clientCA, clientCAKey, clientRoots := newTestTransportCA(t)
	goodClient := newTestTLSLeaf(t, clientCA, clientCAKey, true, reviewerEvidenceTestPeer)
	wrongClient := newTestTLSLeaf(t, clientCA, clientCAKey, true, "spiffe://reviewer.test/ns/acp/sa/other")

	server, err := NewReviewerActionEvidenceMTLSServer("127.0.0.1:0", handler, serverCert, clientRoots)
	if err != nil {
		t.Fatal(err)
	}
	if server.TLSConfig.MinVersion != tls.VersionTLS13 || server.TLSConfig.ClientAuth != tls.RequireAndVerifyClientCert {
		t.Fatal("reviewer evidence listener does not require TLS 1.3 client certificates")
	}
	listener, err := net.Listen("tcp", server.Addr)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = server.ServeTLS(listener, "", "") }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = server.Shutdown(ctx)
	})

	raw, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	call := func(cert []tls.Certificate, maxVersion uint16) (*http.Response, error) {
		t.Helper()
		client := &http.Client{
			Timeout: 3 * time.Second,
			Transport: &http.Transport{TLSClientConfig: &tls.Config{
				RootCAs: serverRoots, Certificates: cert,
				MinVersion: tls.VersionTLS13, MaxVersion: maxVersion,
			}},
		}
		req, err := http.NewRequest(http.MethodPost, "https://"+listener.Addr().String()+ReviewerActionEvidencePath, bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		return client.Do(req)
	}

	response, err := call([]tls.Certificate{goodClient}, 0)
	if err != nil {
		t.Fatalf("valid ACP mTLS client rejected: %v", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("valid ACP mTLS request rejected: status=%d", response.StatusCode)
	}
	var receipt ReviewerActionEvidenceReceipt
	if err := json.NewDecoder(response.Body).Decode(&receipt); err != nil {
		t.Fatal(err)
	}
	if receipt.Status != "VERIFIED" || receipt.Request != request || receipt.SourceDigest == "" {
		t.Fatalf("invalid Guard evidence receipt: %+v", receipt)
	}

	response, err = call([]tls.Certificate{wrongClient}, 0)
	if err != nil {
		t.Fatalf("trusted but unpinned ACP SPIFFE should reach handler: %v", err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unbound ACP SPIFFE identity accepted: status=%d", response.StatusCode)
	}

	response, err = call(nil, 0)
	if err == nil {
		_ = response.Body.Close()
		t.Fatal("reviewer evidence listener accepted a client without a certificate")
	}
	response, err = call([]tls.Certificate{goodClient}, tls.VersionTLS12)
	if err == nil {
		_ = response.Body.Close()
		t.Fatal("reviewer evidence listener negotiated TLS 1.2")
	}
}

func TestReviewerActionEvidenceMTLSServerRejectsIncompleteTrustConfiguration(t *testing.T) {
	request, accepted, resolved := reviewerActionEvidenceFixture(t)
	resolver, err := NewReviewerActionEvidenceResolver(accepted, resolved)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := NewReviewerActionEvidenceHandler(resolver, reviewerEvidenceTestPeer, "tenant-a")
	if err != nil {
		t.Fatal(err)
	}
	serverCA, serverKey, _ := newTestTransportCA(t)
	serverCert := newTestTLSLeaf(t, serverCA, serverKey, false, "")
	clientCA, _, clientRoots := newTestTransportCA(t)
	_ = request
	for _, tc := range []struct {
		name string
		addr string
		h    http.Handler
		cert tls.Certificate
		cas  *x509.CertPool
	}{
		{"missing address", "", handler, serverCert, clientRoots},
		{"missing handler", "127.0.0.1:0", nil, serverCert, clientRoots},
		{"missing server cert", "127.0.0.1:0", handler, tls.Certificate{}, clientRoots},
		{"missing client CA", "127.0.0.1:0", handler, serverCert, nil},
		{"empty client CA", "127.0.0.1:0", handler, serverCert, x509.NewCertPool()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if server, err := NewReviewerActionEvidenceMTLSServer(tc.addr, tc.h, tc.cert, tc.cas); err == nil {
				_ = server.Close()
				t.Fatal("accepted incomplete reviewer evidence mTLS configuration")
			}
		})
	}
	if server, err := NewReviewerActionEvidenceMTLSServer("127.0.0.1:0", http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), serverCert, clientRoots); err == nil {
		_ = server.Close()
		t.Fatal("accepted an arbitrary handler as the reviewer action evidence authority")
	}
	_ = clientCA
}

type reviewerActionEvidenceCancelSource struct {
	value  action.ActionRequest
	calls  int
	cancel context.CancelFunc
}

func (s *reviewerActionEvidenceCancelSource) ResolveReviewAction(_ context.Context, _ postgres.AcceptedSubmission) (action.ActionRequest, error) {
	s.calls++
	if s.calls == 2 {
		s.cancel()
	}
	return s.value, nil
}

func TestReviewerActionEvidenceResolverClassifiesPostflightCancellationAsUnavailable(t *testing.T) {
	request, accepted, resolved := reviewerActionEvidenceFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	source := &reviewerActionEvidenceCancelSource{value: resolved.value, cancel: cancel}
	resolver, err := NewReviewerActionEvidenceResolver(accepted, source)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := resolver.ResolveReviewerActionEvidence(ctx, request); !errors.Is(err, ErrReviewerActionEvidenceUnavailable) {
		t.Fatalf("postflight cancellation mapped to %v, want unavailable", err)
	}
	if source.calls != 2 {
		t.Fatalf("expected both preflight and postflight resolution, calls=%d", source.calls)
	}
}

func TestReviewerActionEvidenceResolverPostflightFreshness(t *testing.T) {
	start := time.Date(2026, 12, 4, 3, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name     string
		advance  time.Duration
		final    time.Duration
		deadline time.Duration
		revoke   bool
		want     error
	}{
		{name: "expires_during_resolution", advance: 5 * time.Second, final: 5 * time.Second, deadline: 5 * time.Second, want: ErrReviewerActionEvidenceDenied},
		{name: "expires_before_return", advance: 4 * time.Second, final: 5 * time.Second, deadline: 5 * time.Second, want: ErrReviewerActionEvidenceDenied},
		{name: "clamp_to_intent", advance: time.Second, final: time.Second, deadline: 5 * time.Second},
		{name: "clock_regresses", advance: -time.Second, final: -time.Second, deadline: time.Minute, want: ErrReviewerActionEvidenceUnavailable},
		{name: "postflight_clock_regresses", advance: 2 * time.Second, final: time.Second, deadline: time.Minute, want: ErrReviewerActionEvidenceUnavailable},
		{name: "revoke_has_no_intent_deadline", advance: time.Second, final: time.Second, revoke: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request, accepted, resolved := reviewerActionEvidenceFixture(t)
			request.Intent.ExpiresAt = start.Add(tc.deadline)
			if tc.revoke {
				request.Intent.Command = "revoke"
				request.Intent.ExpiresAt = time.Time{}
			}
			resolver, err := NewReviewerActionEvidenceResolver(accepted, resolved)
			if err != nil {
				t.Fatal(err)
			}
			samples := []time.Time{start, start.Add(tc.advance), start.Add(tc.final)}
			calls := 0
			resolver.now = func() time.Time {
				if calls >= len(samples) {
					t.Fatal("unexpected clock sample")
				}
				value := samples[calls]
				calls++
				return value
			}
			receipt, err := resolver.ResolveReviewerActionEvidence(context.Background(), request)
			if tc.want != nil {
				if !errors.Is(err, tc.want) || receipt != (ReviewerActionEvidenceReceipt{}) {
					t.Fatalf("invalid freshness returned evidence: %+v %v", receipt, err)
				}
				return
			}
			expected := start.Add(tc.advance).Add(reviewerActionEvidenceTTL)
			if !tc.revoke && request.Intent.ExpiresAt.Before(expected) {
				expected = request.Intent.ExpiresAt
			}
			if err != nil || receipt.Status != "VERIFIED" || !receipt.ExpiresAt.Equal(expected) || resolved.calls != 2 {
				t.Fatalf("incorrect evidence validity: %+v %v", receipt, err)
			}
		})
	}
}
