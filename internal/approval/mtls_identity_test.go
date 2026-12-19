package approval

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func reviewTestCert(t *testing.T, parent *x509.Certificate, parentKey ed25519.PrivateKey, identity string) (*x509.Certificate, ed25519.PrivateKey, tls.Certificate) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(now.UnixNano()),
		Subject:      pkix.Name{CommonName: "approval-test"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	if parent == nil {
		template.IsCA = true
		template.BasicConstraintsValid = true
		template.KeyUsage |= x509.KeyUsageCertSign
		parent, parentKey = template, key
	} else {
		u, err := url.Parse(identity)
		if err != nil {
			t.Fatal(err)
		}
		template.URIs = []*url.URL{u}
		template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, pub, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key, tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: cert}
}

func TestMTLSReviewIdentityBoundary(t *testing.T) {
	const reviewer = "spiffe://review.example/reviewer/alice"
	root, rootKey, _ := reviewTestCert(t, nil, nil, "")
	otherRoot, otherKey, _ := reviewTestCert(t, nil, nil, "")
	leaf, _, credential := reviewTestCert(t, root, rootKey, reviewer)
	runtime, _, runtimeCredential := reviewTestCert(t, root, rootKey, "spiffe://review.example/ns/agents/sa/runtime")
	unknown, _, _ := reviewTestCert(t, root, rootKey, "spiffe://review.example/reviewer/unknown")
	foreign, _, _ := reviewTestCert(t, otherRoot, otherKey, reviewer)
	p := Principal{TenantID: "tenant-a", ActorID: "alice"}
	identity, err := NewMTLSReviewIdentity("review.example", map[string]Principal{reviewer: p}, root)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewMTLSReviewIdentity("review.example", map[string]Principal{"spiffe://review.example/ns/agents/sa/runtime": p}, root); err == nil {
		t.Fatal("runtime binding accepted")
	}
	if _, err := identity.ResolveApprovalPrincipal(context.Background()); err == nil {
		t.Fatal("unauthenticated context accepted")
	}
	state := func(l, ca *x509.Certificate) *tls.ConnectionState {
		return &tls.ConnectionState{HandshakeComplete: true, Version: tls.VersionTLS13,
			PeerCertificates: []*x509.Certificate{l}, VerifiedChains: [][]*x509.Certificate{{l, ca}}}
	}
	for _, tc := range []struct {
		name string
		tls  *tls.ConnectionState
		ok   bool
	}{
		{"reviewer", state(leaf, root), true},
		{"plaintext", nil, false},
		{"runtime", state(runtime, root), false},
		{"unknown reviewer", state(unknown, root), false},
		{"foreign CA", state(foreign, otherRoot), false},
		{"unverified chain", &tls.ConnectionState{HandshakeComplete: true, Version: tls.VersionTLS13, PeerCertificates: []*x509.Certificate{leaf}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/internal/v1/approvals:query", nil)
			req.TLS = tc.tls
			req.Header.Set("X-Actor-ID", "admin")
			v, err := identity.authenticate(req)
			if (err == nil) != tc.ok {
				t.Fatalf("authentication: %v", err)
			}
			if tc.ok {
				ctx := context.WithValue(req.Context(), reviewIdentityKey{}, v)
				got, err := identity.ResolveApprovalPrincipal(ctx)
				if err != nil || got != p {
					t.Fatalf("wrong principal: %+v %v", got, err)
				}
				another, _ := NewMTLSReviewIdentity("review.example", map[string]Principal{reviewer: p}, root)
				if _, err := another.ResolveApprovalPrincipal(ctx); err == nil {
					t.Fatal("foreign resolver context accepted")
				}
			}
		})
	}
	// Real TLS transport: both certificates chain to the configured root,
	// but only the explicitly pinned reviewer URI can enter the service.
	handler, err := identity.Handler(&testReviewAuthority{err: ErrForbidden}, &testReviewStore{})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(handler)
	cas := x509.NewCertPool()
	cas.AddCert(root)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: cas}
	server.StartTLS()
	defer server.Close()
	for _, tc := range []struct {
		name string
		cert tls.Certificate
		want int
	}{
		{"reviewer reaches operation authority", credential, http.StatusForbidden},
		{"runtime rejected at identity boundary", runtimeCredential, http.StatusUnauthorized},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := server.Client()
			base := client.Transport.(*http.Transport).Clone()
			base.TLSClientConfig.MinVersion = tls.VersionTLS13
			base.TLSClientConfig.Certificates = []tls.Certificate{tc.cert}
			defer base.CloseIdleConnections()
			client = &http.Client{Transport: base}
			req, err := http.NewRequest(http.MethodPost, server.URL+"/internal/v1/approvals:query", strings.NewReader(`{"operation_id":"op","approval_id":"approval"}`))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/json")
			response, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			if response.StatusCode != tc.want {
				t.Fatalf("status=%d want=%d", response.StatusCode, tc.want)
			}
		})
	}
}
