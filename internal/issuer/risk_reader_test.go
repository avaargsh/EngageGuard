package issuer

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	riskReaderTenant        = "tenant-a"
	riskReaderOperation     = "11111111-1111-4111-8111-111111111111"
	riskReaderActionHash    = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	riskReaderPolicyVersion = "policy-v1"
	riskReaderRevision      = "risk-revision-7"
	riskReaderServerSPIFFE  = "spiffe://platform.example/ns/risk-authority/sa/api"
	riskReaderClientSPIFFE  = "spiffe://platform.example/ns/tenant-a/sa/guard-risk-reader"
)

type riskReaderTestReceipt struct {
	SchemaVersion   string    `json:"schema_version"`
	DecisionID      string    `json:"decision_id"`
	TenantID        string    `json:"tenant_id"`
	OperationID     string    `json:"operation_id"`
	ActionHash      string    `json:"action_hash"`
	PolicyVersion   string    `json:"policy_version"`
	Revision        string    `json:"revision"`
	PolicyDigest    string    `json:"policy_digest"`
	EvidenceDigest  string    `json:"evidence_digest"`
	RevocationEpoch uint64    `json:"revocation_epoch"`
	Status          string    `json:"status"`
	Revoked         bool      `json:"revoked"`
	IssuedAt        time.Time `json:"issued_at"`
	ExpiresAt       time.Time `json:"expires_at"`
}

type riskReaderTestRequest struct {
	SchemaVersion    string `json:"schema_version"`
	TenantID         string `json:"tenant_id"`
	OperationID      string `json:"operation_id"`
	ActionHash       string `json:"action_hash"`
	PolicyVersion    string `json:"policy_version"`
	ExpectedRevision string `json:"expected_revision"`
}

func riskReaderBinding() ReviewBinding {
	return ReviewBinding{
		TenantID: riskReaderTenant, OperationID: riskReaderOperation,
		ActionHash: riskReaderActionHash, PolicyVersion: riskReaderPolicyVersion,
	}
}

func riskReaderValidReceipt(now time.Time) riskReaderTestReceipt {
	return riskReaderTestReceipt{
		SchemaVersion:   "engageguard.risk-evidence.v1",
		DecisionID:      "risk-decision-7",
		TenantID:        riskReaderTenant,
		OperationID:     riskReaderOperation,
		ActionHash:      riskReaderActionHash,
		PolicyVersion:   riskReaderPolicyVersion,
		Revision:        riskReaderRevision,
		PolicyDigest:    strings.Repeat("b", 64),
		EvidenceDigest:  strings.Repeat("c", 64),
		RevocationEpoch: 4,
		Status:          RiskAllowed,
		IssuedAt:        now.Add(-time.Minute),
		ExpiresAt:       now.Add(5 * time.Minute),
	}
}

func riskReaderTestCA(t *testing.T) (*x509.Certificate, ed25519.PrivateKey) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(now.UnixNano()),
		Subject:               pkix.Name{CommonName: "risk-reader-test-ca"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

func riskReaderTestLeaf(t *testing.T, ca *x509.Certificate, caKey ed25519.PrivateKey, identity string, usage x509.ExtKeyUsage) tls.Certificate {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	uri, err := url.Parse(identity)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(now.UnixNano()),
		Subject:      pkix.Name{CommonName: "risk-reader-test-leaf"},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{usage},
		URIs:         []*url.URL{uri},
	}
	if usage == x509.ExtKeyUsageServerAuth || usage == x509.ExtKeyUsageAny {
		template.DNSNames = []string{"localhost"}
		template.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca, pub, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

func riskReaderTestServer(t *testing.T, identity string, serverUsage x509.ExtKeyUsage, handler http.Handler) (*httptest.Server, *x509.CertPool, tls.Certificate) {
	t.Helper()
	ca, caKey := riskReaderTestCA(t)
	serverCert := riskReaderTestLeaf(t, ca, caKey, identity, serverUsage)
	clientCert := riskReaderTestLeaf(t, ca, caKey, riskReaderClientSPIFFE, x509.ExtKeyUsageClientAuth)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{serverCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    roots,
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, roots, clientCert
}

func riskReaderNewClient(t *testing.T, srv *httptest.Server, roots *x509.CertPool, credential tls.Certificate) *MTLSCurrentRiskReader {
	t.Helper()
	reader, err := NewMTLSCurrentRiskReader(RiskReaderConfig{
		Origin:               srv.URL,
		ExpectedServerSPIFFE: riskReaderServerSPIFFE,
		ExpectedClientSPIFFE: riskReaderClientSPIFFE,
		TenantID:             riskReaderTenant,
		Roots:                roots,
		Credential:           credential,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(reader.CloseIdleConnections)
	return reader
}

func writeRiskReaderReceipt(w http.ResponseWriter, status int, receipt riskReaderTestReceipt) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if status == http.StatusOK {
		_ = json.NewEncoder(w).Encode(receipt)
	}
}

func TestMTLSCurrentRiskReaderReadsFreshExactTenantBoundEvidence(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	receipt := riskReaderValidReceipt(now)
	var reads atomic.Int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reads.Add(1)
		if r.Method != http.MethodPost || r.URL.Path != "/internal/v1/risk-decisions:read" ||
			r.URL.RawQuery != "" || r.Header.Get("Authorization") != "" ||
			r.Header.Get("X-Tenant-ID") != "" || r.Header.Get("Cache-Control") != "no-store" ||
			r.Header.Get("Content-Type") != "application/json" {
			t.Error("unexpected risk-authority request")
		}
		if r.TLS == nil || len(r.TLS.PeerCertificates) != 1 ||
			len(r.TLS.PeerCertificates[0].URIs) != 1 ||
			r.TLS.PeerCertificates[0].URIs[0].String() != riskReaderClientSPIFFE {
			t.Error("risk reader client identity was not authenticated by mTLS")
		}
		var request riskReaderTestRequest
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&request); err != nil {
			t.Errorf("decode risk request: %v", err)
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if request != (riskReaderTestRequest{
			SchemaVersion:    "engageguard.risk-read-request.v1",
			TenantID:         riskReaderTenant,
			OperationID:      riskReaderOperation,
			ActionHash:       riskReaderActionHash,
			PolicyVersion:    riskReaderPolicyVersion,
			ExpectedRevision: riskReaderRevision,
		}) {
			t.Errorf("unexpected risk request: %+v", request)
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		writeRiskReaderReceipt(w, http.StatusOK, receipt)
	})
	srv, roots, clientCert := riskReaderTestServer(t, riskReaderServerSPIFFE, x509.ExtKeyUsageServerAuth, handler)
	reader := riskReaderNewClient(t, srv, roots, clientCert)

	got, err := reader.ReadCurrentRisk(context.Background(), riskReaderBinding(), riskReaderRevision)
	want := RiskEvidence{
		Binding:         riskReaderBinding(),
		DecisionID:      receipt.DecisionID,
		Revision:        receipt.Revision,
		PolicyDigest:    receipt.PolicyDigest,
		EvidenceDigest:  receipt.EvidenceDigest,
		RevocationEpoch: receipt.RevocationEpoch,
		Status:          receipt.Status,
		Revoked:         receipt.Revoked,
		IssuedAt:        receipt.IssuedAt,
		ValidUntil:      receipt.ExpiresAt,
	}
	if err != nil || got != want {
		t.Fatalf("current risk evidence = %+v, %v; want %+v", got, err, want)
	}
	if reads.Load() != 1 {
		t.Fatalf("risk authority reads=%d want=1", reads.Load())
	}
}

func TestMTLSCurrentRiskReaderRejectsWrongTenantBeforeNetwork(t *testing.T) {
	var reads atomic.Int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reads.Add(1)
		http.Error(w, "unexpected", http.StatusInternalServerError)
	})
	srv, roots, cert := riskReaderTestServer(t, riskReaderServerSPIFFE, x509.ExtKeyUsageServerAuth, handler)
	reader := riskReaderNewClient(t, srv, roots, cert)
	binding := riskReaderBinding()
	binding.TenantID = "tenant-b"
	if _, err := reader.ReadCurrentRisk(context.Background(), binding, riskReaderRevision); !errors.Is(err, ErrDenied) {
		t.Fatalf("cross-tenant read error=%v want ErrDenied", err)
	}
	if reads.Load() != 0 {
		t.Fatalf("cross-tenant request reached source: %d", reads.Load())
	}
}

func TestMTLSCurrentRiskReaderFailsClosedOnDecisionDriftAndRevocation(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	base := riskReaderValidReceipt(now)
	cases := []struct {
		name   string
		change func(*riskReaderTestReceipt)
	}{
		{"tenant drift", func(r *riskReaderTestReceipt) { r.TenantID = "tenant-b" }},
		{"operation drift", func(r *riskReaderTestReceipt) { r.OperationID = "other-operation" }},
		{"action hash drift", func(r *riskReaderTestReceipt) { r.ActionHash = strings.Repeat("d", 64) }},
		{"policy version drift", func(r *riskReaderTestReceipt) { r.PolicyVersion = "policy-v2" }},
		{"revision drift", func(r *riskReaderTestReceipt) { r.Revision = "risk-revision-8" }},
		{"invalid policy digest", func(r *riskReaderTestReceipt) { r.PolicyDigest = "not-a-digest" }},
		{"invalid evidence digest", func(r *riskReaderTestReceipt) { r.EvidenceDigest = "not-a-digest" }},
		{"expired", func(r *riskReaderTestReceipt) { r.ExpiresAt = now }},
		{"issued in future", func(r *riskReaderTestReceipt) { r.IssuedAt = now.Add(time.Minute) }},
		{"revoked", func(r *riskReaderTestReceipt) { r.Revoked = true; r.RevocationEpoch++ }},
		{"zero revocation epoch", func(r *riskReaderTestReceipt) { r.RevocationEpoch = 0 }},
		{"denied", func(r *riskReaderTestReceipt) { r.Status = "DENY" }},
		{"review required", func(r *riskReaderTestReceipt) { r.Status = "REVIEW_REQUIRED" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			receipt := base
			tc.change(&receipt)
			handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				writeRiskReaderReceipt(w, http.StatusOK, receipt)
			})
			srv, roots, cert := riskReaderTestServer(t, riskReaderServerSPIFFE, x509.ExtKeyUsageServerAuth, handler)
			reader := riskReaderNewClient(t, srv, roots, cert)
			if got, err := reader.ReadCurrentRisk(context.Background(), riskReaderBinding(), riskReaderRevision); !errors.Is(err, ErrDenied) || got != (RiskEvidence{}) {
				t.Fatalf("unsafe risk evidence accepted: %+v %v", got, err)
			}
		})
	}
}

func TestMTLSCurrentRiskReaderClassifiesSourceStatusAndMalformedReceipts(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	valid, err := json.Marshal(riskReaderValidReceipt(now))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		status int
		body   string
		want   error
	}{
		{"source denied", http.StatusForbidden, "", ErrDenied},
		{"source missing decision", http.StatusNotFound, "", ErrDenied},
		{"source revision conflict", http.StatusConflict, "", ErrDenied},
		{"source unavailable", http.StatusServiceUnavailable, "", ErrUnavailable},
		{"malformed json", http.StatusOK, "{", ErrUnavailable},
		{"unknown field", http.StatusOK, strings.TrimSuffix(string(valid), "}") + `, "unexpected":true}`, ErrUnavailable},
		{"duplicate field", http.StatusOK, strings.TrimSuffix(string(valid), "}") + `, "tenant_id":"tenant-a"}`, ErrUnavailable},
		{"trailing json", http.StatusOK, string(valid) + " {}", ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Cache-Control", "no-store")
				w.WriteHeader(tc.status)
				if tc.status == http.StatusOK {
					_, _ = w.Write([]byte(tc.body))
				}
			})
			srv, roots, cert := riskReaderTestServer(t, riskReaderServerSPIFFE, x509.ExtKeyUsageServerAuth, handler)
			reader := riskReaderNewClient(t, srv, roots, cert)
			if got, err := reader.ReadCurrentRisk(context.Background(), riskReaderBinding(), riskReaderRevision); !errors.Is(err, tc.want) || got != (RiskEvidence{}) {
				t.Fatalf("status/body classification got=%+v err=%v want=%v", got, err, tc.want)
			}
		})
	}
}

func TestMTLSCurrentRiskReaderPinsBothWorkloadIdentitiesAndCertificatePurposes(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeRiskReaderReceipt(w, http.StatusOK, riskReaderValidReceipt(time.Now().UTC().Truncate(time.Microsecond)))
	})
	t.Run("wrong server SPIFFE", func(t *testing.T) {
		srv, roots, cert := riskReaderTestServer(t, "spiffe://platform.example/ns/other/sa/api", x509.ExtKeyUsageServerAuth, handler)
		reader := riskReaderNewClient(t, srv, roots, cert)
		if _, err := reader.ReadCurrentRisk(context.Background(), riskReaderBinding(), riskReaderRevision); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("wrong server SPIFFE accepted: %v", err)
		}
	})
	t.Run("server missing serverAuth", func(t *testing.T) {
		srv, roots, cert := riskReaderTestServer(t, riskReaderServerSPIFFE, x509.ExtKeyUsageAny, handler)
		reader := riskReaderNewClient(t, srv, roots, cert)
		if _, err := reader.ReadCurrentRisk(context.Background(), riskReaderBinding(), riskReaderRevision); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("server without explicit serverAuth accepted: %v", err)
		}
	})
	t.Run("client identity mismatch", func(t *testing.T) {
		srv, roots, cert := riskReaderTestServer(t, riskReaderServerSPIFFE, x509.ExtKeyUsageServerAuth, handler)
		_, err := NewMTLSCurrentRiskReader(RiskReaderConfig{
			Origin:               srv.URL,
			ExpectedServerSPIFFE: riskReaderServerSPIFFE,
			ExpectedClientSPIFFE: "spiffe://platform.example/ns/tenant-b/sa/guard-risk-reader",
			TenantID:             riskReaderTenant,
			Roots:                roots,
			Credential:           cert,
		})
		if err == nil {
			t.Fatal("client certificate mapped to another tenant accepted")
		}
	})
	t.Run("client missing clientAuth", func(t *testing.T) {
		ca, caKey := riskReaderTestCA(t)
		roots := x509.NewCertPool()
		roots.AddCert(ca)
		cert := riskReaderTestLeaf(t, ca, caKey, riskReaderClientSPIFFE, x509.ExtKeyUsageServerAuth)
		srv := httptest.NewUnstartedServer(handler)
		srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{riskReaderTestLeaf(t, ca, caKey, riskReaderServerSPIFFE, x509.ExtKeyUsageServerAuth)}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots}
		srv.StartTLS()
		t.Cleanup(srv.Close)
		_, err := NewMTLSCurrentRiskReader(RiskReaderConfig{
			Origin:               srv.URL,
			ExpectedServerSPIFFE: riskReaderServerSPIFFE,
			ExpectedClientSPIFFE: riskReaderClientSPIFFE,
			TenantID:             riskReaderTenant,
			Roots:                roots,
			Credential:           cert,
		})
		if err == nil {
			t.Fatal("client certificate without ClientAuth accepted")
		}
	})
}

func TestMTLSCurrentRiskReaderDoesNotFollowRedirectsOrUseCanceledContexts(t *testing.T) {
	var targetCalls atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		targetCalls.Add(1)
		http.Error(w, "redirect target reached", http.StatusInternalServerError)
	}))
	t.Cleanup(target.Close)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	})
	srv, roots, cert := riskReaderTestServer(t, riskReaderServerSPIFFE, x509.ExtKeyUsageServerAuth, handler)
	reader := riskReaderNewClient(t, srv, roots, cert)
	if _, err := reader.ReadCurrentRisk(context.Background(), riskReaderBinding(), riskReaderRevision); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("redirect was followed: %v", err)
	}
	if targetCalls.Load() != 0 {
		t.Fatal("redirect target reached")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := reader.ReadCurrentRisk(ctx, riskReaderBinding(), riskReaderRevision); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("canceled context accepted: %v", err)
	}
}
