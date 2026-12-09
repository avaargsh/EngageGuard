package executorpep

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/avaargsh/EngageGuard/internal/action"
	"github.com/avaargsh/EngageGuard/internal/issuer"
)

// The mutable credential catalog is an isolated authority fixture. It is
// deliberately independent of the peer and models revocation, not a real
// production credential registry or a protected operation.
type credentialLifecycleFixture struct {
	mu          sync.Mutex
	active      map[ExecutorCredential]bool
	hash        string
	outage      bool
	revokeFirst bool
	liveReads   int
	ledgerReads int
}

func (f *credentialLifecycleFixture) VerifyResolvedCurrent(_ context.Context, credential ExecutorCredential, permit, attempt string, a action.ActionRequest) (issuer.Authorization, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.liveReads++
	if f.outage {
		return issuer.Authorization{}, ErrUnavailable
	}
	hash, err := action.ActionHash(a)
	if err != nil || hash != f.hash || permit != testPermitID || attempt != testAttemptID || !f.active[credential] {
		return issuer.Authorization{}, ErrLiveDenied
	}
	if f.revokeFirst && f.liveReads == 1 {
		delete(f.active, credential)
	}
	return testCurrentAuthorization(a), nil
}

func (f *credentialLifecycleFixture) InspectResolvedPreEffectAuthority(_ context.Context, permit, attempt string, a action.ActionRequest, current issuer.Authorization) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ledgerReads++
	hash, err := action.ActionHash(a)
	if err != nil || hash != f.hash || permit != testPermitID || attempt != testAttemptID || !current.MatchesResolvedAction(a, time.Now()) {
		return ErrBlocked
	}
	return nil
}

func TestResolvedGateExactCredentialLifecycleOverMTLS(t *testing.T) {
	clientCA, serverCA := issueTestCA(t), issueTestCA(t)
	oldCert := issueTestLeaf(t, clientCA, true, goodExecutorID)
	newCert := issueTestLeaf(t, clientCA, true, goodExecutorID)
	oldCredential := expectedExecutorCredential(clientCA.cert.Raw, oldCert.Certificate[0])
	newCredential := expectedExecutorCredential(clientCA.cert.Raw, newCert.Certificate[0])
	if oldCredential == newCredential {
		t.Fatal("same-name certificates unexpectedly identical")
	}
	wrongRoot := newCredential
	wrongRoot.TrustRootSHA256 = oldCredential.LeafSHA256
	a := resolvedActionFixture()
	hash, err := action.ActionHash(a)
	if err != nil {
		t.Fatal(err)
	}
	f := &credentialLifecycleFixture{hash: hash}
	g, err := NewResolvedGate(ResolvedBinding{
		Binding:           Binding{ExecutorSPIFFEID: goodExecutorID, TenantID: a.TenantID, Audience: a.Audience, ClientRoot: clientCA.cert},
		ToolBindingDigest: a.ToolBindingDigest,
	}, f, f, activeCredentialFixture{})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		resolved := a
		if r.URL.Path == "/different-binding" {
			resolved.ToolBindingDigest = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
		}
		err := g.Check(r.Context(), r.TLS, testPermitID, testAttemptID, resolved)
		switch {
		case err == nil:
			w.WriteHeader(http.StatusNoContent)
		case errors.Is(err, ErrBlocked):
			w.WriteHeader(http.StatusForbidden)
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	srv.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{issueTestLeaf(t, serverCA, false, "")},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clientCA.roots,
	}
	srv.StartTLS()
	defer srv.Close()

	for _, tc := range []struct {
		name        string
		cert        tls.Certificate
		active      ExecutorCredential
		path        string
		outage      bool
		revokeFirst bool
		status      int
		live        int
		ledger      int
	}{
		{"original active", oldCert, oldCredential, "/", false, false, 204, 2, 2},
		{"same SPIFFE unknown leaf", newCert, oldCredential, "/", false, false, 403, 1, 0},
		{"rotated old leaf revoked", oldCert, newCredential, "/", false, false, 403, 1, 0},
		{"rotated new leaf accepted", newCert, newCredential, "/", false, false, 204, 2, 2},
		{"wrong pinned root observation", newCert, wrongRoot, "/", false, false, 403, 1, 0},
		{"revoked between live reads", newCert, newCredential, "/", false, true, 403, 2, 1},
		{"authority unavailable", newCert, newCredential, "/", true, false, 503, 1, 0},
		{"same audience different binding", newCert, newCredential, "/different-binding", false, false, 403, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f.mu.Lock()
			f.active = map[ExecutorCredential]bool{tc.active: true}
			f.outage, f.revokeFirst = tc.outage, tc.revokeFirst
			f.liveReads, f.ledgerReads = 0, 0
			f.mu.Unlock()
			client := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{
				DisableKeepAlives: true, TLSClientConfig: &tls.Config{
					MinVersion: tls.VersionTLS13, RootCAs: serverCA.roots, Certificates: []tls.Certificate{tc.cert},
				},
			}}
			defer client.CloseIdleConnections()
			res, err := client.Get(srv.URL + tc.path)
			if err != nil {
				t.Fatal(err)
			}
			res.Body.Close()
			f.mu.Lock()
			live, ledger := f.liveReads, f.ledgerReads
			f.mu.Unlock()
			if res.StatusCode != tc.status || live != tc.live || ledger != tc.ledger {
				t.Fatalf("status=%d live=%d ledger=%d, want %d/%d/%d", res.StatusCode, live, ledger, tc.status, tc.live, tc.ledger)
			}
		})
	}
	if t.Failed() {
		return
	}
	t.Log("GUARD_RESOLVED_EXECUTOR_CREDENTIAL_CANDIDATE_PASS mtls=real same_spiffe_distinct_leaf=true rotation=verified revoked=denied mid_read_revocation=denied outage=denied binding_drift=denied registry=fixture effect=absent production=false")
}

func TestResolvedGateRejectsChangedPeerCredentialDuringRead(t *testing.T) {
	ca := issueTestCA(t)
	original := verifiedPeer(t, ca, goodExecutorID)
	replacement := verifiedPeer(t, ca, goodExecutorID)
	a := resolvedActionFixture()
	s := &resolvedSources{
		expected: expectedExecutorCredential(ca.cert.Raw, original.PeerCertificates[0].Raw),
		onLive:   func() { *original = *replacement },
	}
	g, err := NewResolvedGate(ResolvedBinding{
		Binding:           Binding{ExecutorSPIFFEID: goodExecutorID, TenantID: a.TenantID, Audience: a.Audience, ClientRoot: ca.cert},
		ToolBindingDigest: a.ToolBindingDigest,
	}, s, s, activeCredentialFixture{})
	if err != nil {
		t.Fatal(err)
	}
	if err := g.Check(context.Background(), original, testPermitID, testAttemptID, a); !errors.Is(err, ErrBlocked) {
		t.Fatalf("changed credential accepted: %v", err)
	}
	if !reflect.DeepEqual(s.order, []string{"live"}) {
		t.Fatalf("changed credential reached further reads: %v", s.order)
	}
}
