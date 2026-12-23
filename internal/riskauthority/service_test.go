package riskauthority

import (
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
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	testTrustDomain     = "platform.example"
	testTenant          = "tenant-a"
	testOperation       = "11111111-1111-4111-8111-111111111111"
	testActionHash      = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	testPolicyVersion   = "policy-v1"
	testEvaluatorSPIFFE = "spiffe://platform.example/ns/tenant-a/sa/risk-evaluator"
	testReaderSPIFFE    = "spiffe://platform.example/ns/tenant-a/sa/guard-risk-reader"
	testRevokerSPIFFE   = "spiffe://platform.example/ns/tenant-a/sa/risk-revoker"
	testAdminSPIFFE     = "spiffe://platform.example/ns/risk-authority/sa/policy-admin"
	testRevision        = "risk-11111111-1111-4111-8111-111111111111"
)

type memoryStore struct {
	mu          sync.Mutex
	policies    map[string]PolicyRecord
	decisions   map[string]Decision
	revocations map[string]revocationRecord
}

type revocationRecord struct {
	by     string
	reason string
	at     time.Time
}

func newMemoryStore() *memoryStore {
	return &memoryStore{policies: map[string]PolicyRecord{}, decisions: map[string]Decision{}, revocations: map[string]revocationRecord{}}
}
func policyKey(tenant, version string) string { return tenant + "\x00" + version }
func (m *memoryStore) PutPolicy(_ context.Context, manifest PolicyManifest, signature, registeredBy string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := policyKey(manifest.TenantID, manifest.PolicyVersion)
	record := PolicyRecord{Manifest: manifest, Signature: signature, RegisteredBy: registeredBy}
	if old, ok := m.policies[key]; ok {
		if reflect.DeepEqual(old, record) {
			return nil
		}
		return ErrConflict
	}
	m.policies[key] = record
	return nil
}
func (m *memoryStore) GetPolicy(_ context.Context, tenant, version string) (PolicyRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	record, ok := m.policies[policyKey(tenant, version)]
	if !ok {
		return PolicyRecord{}, ErrNotFound
	}
	return record, nil
}
func (m *memoryStore) PutDecision(_ context.Context, decision Decision) (Decision, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if old, ok := m.decisions[decision.DecisionID]; ok {
		if reflect.DeepEqual(old, decision) {
			return old, nil
		}
		return Decision{}, ErrConflict
	}
	m.decisions[decision.DecisionID] = decision
	return decision, nil
}
func (m *memoryStore) ReadDecision(_ context.Context, binding ReviewBinding, revision string) (Decision, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var found *Decision
	for _, decision := range m.decisions {
		if decision.Binding == binding {
			copy := decision
			found = &copy
			break
		}
	}
	if found == nil {
		return Decision{}, ErrNotFound
	}
	if found.Revision != revision {
		return Decision{}, ErrConflict
	}
	if revoked, ok := m.revocations[found.DecisionID]; ok {
		found.Revoked = true
		found.RevocationEpoch = 2
		_ = revoked
	}
	return *found, nil
}
func (m *memoryStore) Revoke(_ context.Context, tenant, decisionID, revision, revokedBy, reasonDigest string, now time.Time) (Decision, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	decision, ok := m.decisions[decisionID]
	if !ok || decision.Binding.TenantID != tenant {
		return Decision{}, ErrNotFound
	}
	if decision.Revision != revision {
		return Decision{}, ErrConflict
	}
	if old, ok := m.revocations[decisionID]; ok {
		if old.by == revokedBy && old.reason == reasonDigest {
			decision.Revoked = true
			decision.RevocationEpoch = 2
			return decision, nil
		}
		return Decision{}, ErrConflict
	}
	m.revocations[decisionID] = revocationRecord{by: revokedBy, reason: reasonDigest, at: now}
	decision.Revoked = true
	decision.RevocationEpoch = 2
	return decision, nil
}

func testKeys(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey, ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	rootPub, rootPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	evalPub, evalPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return rootPub, rootPriv, evalPub, evalPriv
}
func testNow() time.Time        { return time.Now().UTC().Truncate(time.Second) }
func digest(data []byte) string { sum := sha256.Sum256(data); return hex.EncodeToString(sum[:]) }
func signJSON(t *testing.T, private ed25519.PrivateKey, value any) string {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(ed25519.Sign(private, raw))
}
func testManifest(t *testing.T, root ed25519.PrivateKey, evaluator ed25519.PublicKey) SignedPolicyManifest {
	t.Helper()
	doc := []byte("policy artifact bytes: version one; evaluator owns semantics")
	manifest := PolicyManifest{
		SchemaVersion: PolicySchemaV1, TenantID: testTenant, PolicyVersion: testPolicyVersion,
		PolicyDigest: digest(doc), EvaluatorSPIFFE: testEvaluatorSPIFFE,
		EvaluatorPublicKey: base64.StdEncoding.EncodeToString(evaluator),
		PolicyDocument:     doc, NotBefore: testNow().Add(-time.Minute), ExpiresAt: testNow().Add(time.Hour),
	}
	return SignedPolicyManifest{Manifest: manifest, Signature: signJSON(t, root, manifest)}
}
func testAssertion(t *testing.T, evaluator ed25519.PrivateKey, manifest PolicyManifest, status string) SignedEvaluation {
	t.Helper()
	assertion := EvaluationAssertion{
		SchemaVersion: EvaluationSchemaV1, AssertionID: "11111111-1111-4111-8111-111111111111",
		TenantID: testTenant, OperationID: testOperation, ActionHash: testActionHash,
		PolicyVersion: testPolicyVersion, PolicyDigest: manifest.PolicyDigest,
		EvidenceDigest: strings.Repeat("c", 64), Status: status,
		IssuedAt: testNow().Add(-time.Second), ExpiresAt: testNow().Add(5 * time.Minute),
	}
	return SignedEvaluation{Assertion: assertion, Signature: signJSON(t, evaluator, assertion)}
}
func testService(t *testing.T) (*Service, *memoryStore, ed25519.PrivateKey, ed25519.PrivateKey, SignedPolicyManifest) {
	t.Helper()
	rootPub, rootPriv, evaluatorPub, evaluatorPriv := testKeys(t)
	store := newMemoryStore()
	service, err := NewService(Config{TrustDomain: testTrustDomain, PolicyRootPublicKey: rootPub, MaxDecisionTTL: 10 * time.Minute, Now: testNow}, store)
	if err != nil {
		t.Fatal(err)
	}
	manifest := testManifest(t, rootPriv, evaluatorPub)
	if err := service.RegisterPolicy(context.Background(), WorkloadIdentity{SPIFFEID: testAdminSPIFFE, Role: RolePolicyAdmin}, manifest); err != nil {
		t.Fatalf("register signed policy: %v", err)
	}
	return service, store, rootPriv, evaluatorPriv, manifest
}

func TestSignedPolicyEvaluateReadAndRevokeLifecycle(t *testing.T) {
	service, _, _, evaluatorPriv, signedPolicy := testService(t)
	evaluator := WorkloadIdentity{SPIFFEID: testEvaluatorSPIFFE, TenantID: testTenant, Role: RoleRiskEvaluator}
	reader := WorkloadIdentity{SPIFFEID: testReaderSPIFFE, TenantID: testTenant, Role: RoleRiskReader}
	revoker := WorkloadIdentity{SPIFFEID: testRevokerSPIFFE, TenantID: testTenant, Role: RoleRiskRevoker}
	signed := testAssertion(t, evaluatorPriv, signedPolicy.Manifest, StatusAllow)
	decision, err := service.Evaluate(context.Background(), evaluator, signed)
	if err != nil {
		t.Fatalf("evaluate signed decision: %v", err)
	}
	if decision.DecisionID != signed.Assertion.AssertionID || decision.Revision != "risk-"+signed.Assertion.AssertionID ||
		decision.Status != StatusAllow || decision.Revoked || decision.RevocationEpoch != 1 ||
		decision.PolicyDigest != signedPolicy.Manifest.PolicyDigest || decision.EvidenceDigest != signed.Assertion.EvidenceDigest {
		t.Fatalf("unexpected persisted decision: %+v", decision)
	}
	replayed, err := service.Evaluate(context.Background(), evaluator, signed)
	if err != nil || !reflect.DeepEqual(replayed, decision) {
		t.Fatalf("idempotent evaluation replay = %+v, %v", replayed, err)
	}
	readRequest := ReadRequest{
		SchemaVersion: ReadRequestSchemaV1, TenantID: testTenant, OperationID: testOperation,
		ActionHash: testActionHash, PolicyVersion: testPolicyVersion, ExpectedRevision: decision.Revision,
	}
	current, err := service.ReadCurrent(context.Background(), reader, readRequest)
	if err != nil || !reflect.DeepEqual(current, decision) {
		t.Fatalf("current decision = %+v, %v", current, err)
	}
	revoked, err := service.Revoke(context.Background(), revoker, RevokeRequest{
		SchemaVersion: RevokeRequestSchemaV1, TenantID: testTenant, DecisionID: decision.DecisionID,
		ExpectedRevision: decision.Revision, ReasonDigest: strings.Repeat("d", 64),
	})
	if err != nil || !revoked.Revoked || revoked.RevocationEpoch != 2 {
		t.Fatalf("revoke = %+v, %v", revoked, err)
	}
	current, err = service.ReadCurrent(context.Background(), reader, readRequest)
	if err != nil || !current.Revoked || current.RevocationEpoch != 2 {
		t.Fatalf("revoked current decision = %+v, %v", current, err)
	}
}

func TestPolicyAndEvaluationFailClosedOnUntrustedSignaturesAndBindings(t *testing.T) {
	service, _, rootPriv, evaluatorPriv, signedPolicy := testService(t)
	admin := WorkloadIdentity{SPIFFEID: testAdminSPIFFE, Role: RolePolicyAdmin}
	badSignature := signedPolicy
	badSignature.Signature = base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	if err := service.RegisterPolicy(context.Background(), admin, badSignature); !errors.Is(err, ErrDenied) {
		t.Fatalf("unsigned policy accepted: %v", err)
	}
	badDigest := signedPolicy
	badDigest.Manifest.PolicyDigest = strings.Repeat("f", 64)
	badDigest.Signature = signJSON(t, rootPriv, badDigest.Manifest)
	if err := service.RegisterPolicy(context.Background(), admin, badDigest); !errors.Is(err, ErrDenied) {
		t.Fatalf("policy digest mismatch accepted: %v", err)
	}
	evaluator := WorkloadIdentity{SPIFFEID: testEvaluatorSPIFFE, TenantID: testTenant, Role: RoleRiskEvaluator}
	signed := testAssertion(t, evaluatorPriv, signedPolicy.Manifest, StatusAllow)
	wrongIdentity := evaluator
	wrongIdentity.SPIFFEID = "spiffe://platform.example/ns/tenant-b/sa/risk-evaluator"
	if _, err := service.Evaluate(context.Background(), wrongIdentity, signed); !errors.Is(err, ErrDenied) {
		t.Fatalf("cross-tenant evaluator identity accepted: %v", err)
	}
	signed.Signature = base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	if _, err := service.Evaluate(context.Background(), evaluator, signed); !errors.Is(err, ErrDenied) {
		t.Fatalf("unsigned evaluator assertion accepted: %v", err)
	}
	altered := testAssertion(t, evaluatorPriv, signedPolicy.Manifest, StatusAllow)
	altered.Assertion.ActionHash = strings.Repeat("e", 64)
	if _, err := service.Evaluate(context.Background(), evaluator, altered); !errors.Is(err, ErrDenied) {
		t.Fatalf("modified action binding accepted: %v", err)
	}
}

func TestEvaluateRejectsExpiredAndUnsupportedPolicyDecisions(t *testing.T) {
	service, _, _, evaluatorPriv, signedPolicy := testService(t)
	evaluator := WorkloadIdentity{SPIFFEID: testEvaluatorSPIFFE, TenantID: testTenant, Role: RoleRiskEvaluator}
	expired := testAssertion(t, evaluatorPriv, signedPolicy.Manifest, StatusAllow)
	expired.Assertion.ExpiresAt = testNow().Add(-time.Second)
	expired.Signature = signJSON(t, evaluatorPriv, expired.Assertion)
	if _, err := service.Evaluate(context.Background(), evaluator, expired); !errors.Is(err, ErrDenied) {
		t.Fatalf("expired risk assertion accepted: %v", err)
	}
	for _, status := range []string{"", "ALLOW_WITH_WARNING", "UNKNOWN"} {
		assertion := testAssertion(t, evaluatorPriv, signedPolicy.Manifest, status)
		if _, err := service.Evaluate(context.Background(), evaluator, assertion); !errors.Is(err, ErrDenied) {
			t.Fatalf("unsupported status %q accepted: %v", status, err)
		}
	}
}

func TestReadAndRevokeAreTenantAndRevisionBound(t *testing.T) {
	service, _, _, evaluatorPriv, signedPolicy := testService(t)
	evaluator := WorkloadIdentity{SPIFFEID: testEvaluatorSPIFFE, TenantID: testTenant, Role: RoleRiskEvaluator}
	decision, err := service.Evaluate(context.Background(), evaluator, testAssertion(t, evaluatorPriv, signedPolicy.Manifest, StatusAllow))
	if err != nil {
		t.Fatal(err)
	}
	reader := WorkloadIdentity{SPIFFEID: testReaderSPIFFE, TenantID: testTenant, Role: RoleRiskReader}
	request := ReadRequest{SchemaVersion: ReadRequestSchemaV1, TenantID: "tenant-b", OperationID: testOperation, ActionHash: testActionHash, PolicyVersion: testPolicyVersion, ExpectedRevision: decision.Revision}
	if _, err := service.ReadCurrent(context.Background(), reader, request); !errors.Is(err, ErrDenied) {
		t.Fatalf("request tenant overrode mTLS identity: %v", err)
	}
	request.TenantID = testTenant
	request.ExpectedRevision = "risk-stale-revision"
	if _, err := service.ReadCurrent(context.Background(), reader, request); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale revision accepted: %v", err)
	}
	revoker := WorkloadIdentity{SPIFFEID: testRevokerSPIFFE, TenantID: testTenant, Role: RoleRiskRevoker}
	revoke := RevokeRequest{SchemaVersion: RevokeRequestSchemaV1, TenantID: testTenant, DecisionID: decision.DecisionID, ExpectedRevision: "risk-stale-revision", ReasonDigest: strings.Repeat("d", 64)}
	if _, err := service.Revoke(context.Background(), revoker, revoke); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale revocation accepted: %v", err)
	}
}

func tlsIdentityRequest(method, path, identity string, body []byte) *http.Request {
	request := httptest.NewRequest(method, path, strings.NewReader(string(body)))
	request.Header.Set("Content-Type", "application/json")
	uri, _ := url.Parse(identity)
	peer := &x509.Certificate{URIs: []*url.URL{uri}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	request.TLS = &tls.ConnectionState{
		Version: tls.VersionTLS13, HandshakeComplete: true,
		PeerCertificates: []*x509.Certificate{peer}, VerifiedChains: [][]*x509.Certificate{{peer}},
	}
	return request
}

func TestHTTPHandlerRequiresVerifiedMTLSAndUsesSPIFFEIdentity(t *testing.T) {
	service, _, _, evaluatorPriv, signedPolicy := testService(t)
	handler := NewHandler(service)
	raw, err := json.Marshal(signedPolicy)
	if err != nil {
		t.Fatal(err)
	}
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, tlsIdentityRequest(http.MethodPost, PolicyRegisterPath, testAdminSPIFFE, raw))
	if recorder.Code != http.StatusOK && recorder.Code != http.StatusCreated {
		t.Fatalf("register policy HTTP status=%d body=%s", recorder.Code, recorder.Body.String())
	}

	signed := testAssertion(t, evaluatorPriv, signedPolicy.Manifest, StatusAllow)
	raw, _ = json.Marshal(signed)
	recorder = httptest.NewRecorder()
	handler.ServeHTTP(recorder, tlsIdentityRequest(http.MethodPost, EvaluatePath, testEvaluatorSPIFFE, raw))
	if recorder.Code != http.StatusCreated {
		t.Fatalf("evaluate HTTP status=%d body=%s", recorder.Code, recorder.Body.String())
	}

	raw, _ = json.Marshal(ReadRequest{SchemaVersion: ReadRequestSchemaV1, TenantID: testTenant, OperationID: testOperation, ActionHash: testActionHash, PolicyVersion: testPolicyVersion, ExpectedRevision: "risk-" + signed.Assertion.AssertionID})
	recorder = httptest.NewRecorder()
	handler.ServeHTTP(recorder, tlsIdentityRequest(http.MethodPost, ReadPath, testReaderSPIFFE, raw))
	if recorder.Code != http.StatusOK {
		t.Fatalf("read HTTP status=%d body=%s", recorder.Code, recorder.Body.String())
	}

	recorder = httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodPost, ReadPath, strings.NewReader(string(raw))))
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("plaintext HTTP accepted: %d", recorder.Code)
	}
}

// Do not commit a signed representation that cannot be reconstructed from
// timestamptz. The signer must supply canonical UTC microsecond instants.
func TestSignedTimestampRequiresLosslessUTC(t *testing.T) {
	service, _, root, evaluatorKey, policy := testService(t)
	ctx := context.Background()
	admin := WorkloadIdentity{SPIFFEID: testAdminSPIFFE, Role: RolePolicyAdmin}
	evaluator := WorkloadIdentity{SPIFFEID: testEvaluatorSPIFFE, TenantID: testTenant, Role: RoleRiskEvaluator}
	for _, tc := range []struct {
		name   string
		mutate func(time.Time) time.Time
	}{
		{"non-UTC", func(v time.Time) time.Time { return v.In(time.FixedZone("offset", -6*60*60)) }},
		{"sub-microsecond", func(v time.Time) time.Time { return v.Add(time.Nanosecond) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := policy
			bad.Manifest.PolicyVersion = "noncanonical-" + tc.name
			bad.Manifest.NotBefore = tc.mutate(bad.Manifest.NotBefore)
			bad.Signature = signJSON(t, root, bad.Manifest)
			if err := service.RegisterPolicy(ctx, admin, bad); !errors.Is(err, ErrDenied) {
				t.Fatalf("unreconstructable policy accepted: %v", err)
			}
			assertion := testAssertion(t, evaluatorKey, policy.Manifest, StatusAllow)
			assertion.Assertion.IssuedAt = tc.mutate(assertion.Assertion.IssuedAt)
			assertion.Signature = signJSON(t, evaluatorKey, assertion.Assertion)
			if _, err := service.Evaluate(ctx, evaluator, assertion); !errors.Is(err, ErrDenied) {
				t.Fatalf("unreconstructable assertion accepted: %v", err)
			}
		})
	}
}
