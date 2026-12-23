package riskauthority

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const (
	PolicySchemaV1        = "engageguard.risk-policy.v1"
	EvaluationSchemaV1    = "engageguard.risk-evaluation.v1"
	ReadRequestSchemaV1   = "engageguard.risk-read-request.v1"
	RevokeRequestSchemaV1 = "engageguard.risk-revoke-request.v1"
	RiskEvidenceSchemaV1  = "engageguard.risk-evidence.v1"

	StatusAllow          = "ALLOW"
	StatusDeny           = "DENY"
	StatusReviewRequired = "REVIEW_REQUIRED"

	RolePolicyAdmin   = "policy-admin"
	RoleRiskEvaluator = "risk-evaluator"
	RoleRiskReader    = "guard-risk-reader"
	RoleRiskRevoker   = "risk-revoker"

	PolicyRegisterPath = "/internal/v1/policies:register"
	EvaluatePath       = "/internal/v1/risk-decisions:evaluate"
	ReadPath           = "/internal/v1/risk-decisions:read"
	RevokePath         = "/internal/v1/risk-decisions:revoke"

	maxRequestBytes = 96 << 10
)

var (
	ErrInvalid     = errors.New("invalid risk authority request")
	ErrDenied      = errors.New("risk authority request denied")
	ErrNotFound    = errors.New("risk decision or policy not found")
	ErrConflict    = errors.New("risk authority revision or immutable record conflict")
	ErrUnavailable = errors.New("risk authority unavailable")
	ErrSchemaDrift = errors.New("risk authority PostgreSQL schema drift")

	tenantPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
	tokenPattern  = regexp.MustCompile(`^[!-~]{1,512}$`)
	digestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
	uuidPattern   = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	schemaPattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)
)

// ReviewBinding is the exact tenant-scoped intent reviewed by the evaluator.
type ReviewBinding struct {
	TenantID      string
	OperationID   string
	ActionHash    string
	PolicyVersion string
}

// PolicyManifest is signed by the configured policy root. PolicyDocument is
// opaque here: this service never interprets it or invents an ALLOW decision.
type PolicyManifest struct {
	SchemaVersion      string    `json:"schema_version"`
	TenantID           string    `json:"tenant_id"`
	PolicyVersion      string    `json:"policy_version"`
	PolicyDigest       string    `json:"policy_digest"`
	EvaluatorSPIFFE    string    `json:"evaluator_spiffe_id"`
	EvaluatorPublicKey string    `json:"evaluator_public_key"`
	PolicyDocument     []byte    `json:"policy_document"`
	NotBefore          time.Time `json:"not_before"`
	ExpiresAt          time.Time `json:"expires_at"`
}
type SignedPolicyManifest struct {
	Manifest  PolicyManifest `json:"manifest"`
	Signature string         `json:"signature"`
}

// EvaluationAssertion is signed by the evaluator key pinned in the policy
// manifest. The Risk Authority verifies, persists and revokes signed outcomes;
// policy evaluation itself remains the responsibility of that trusted worker.
type EvaluationAssertion struct {
	SchemaVersion  string    `json:"schema_version"`
	AssertionID    string    `json:"assertion_id"`
	TenantID       string    `json:"tenant_id"`
	OperationID    string    `json:"operation_id"`
	ActionHash     string    `json:"action_hash"`
	PolicyVersion  string    `json:"policy_version"`
	PolicyDigest   string    `json:"policy_digest"`
	EvidenceDigest string    `json:"evidence_digest"`
	Status         string    `json:"status"`
	IssuedAt       time.Time `json:"issued_at"`
	ExpiresAt      time.Time `json:"expires_at"`
}
type SignedEvaluation struct {
	Assertion EvaluationAssertion `json:"assertion"`
	Signature string              `json:"signature"`
}
type ReadRequest struct {
	SchemaVersion    string `json:"schema_version"`
	TenantID         string `json:"tenant_id"`
	OperationID      string `json:"operation_id"`
	ActionHash       string `json:"action_hash"`
	PolicyVersion    string `json:"policy_version"`
	ExpectedRevision string `json:"expected_revision"`
}
type RevokeRequest struct {
	SchemaVersion    string `json:"schema_version"`
	TenantID         string `json:"tenant_id"`
	DecisionID       string `json:"decision_id"`
	ExpectedRevision string `json:"expected_revision"`
	ReasonDigest     string `json:"reason_digest"`
}
type WorkloadIdentity struct {
	SPIFFEID string
	TenantID string
	Role     string
}
type PolicyRecord struct {
	Manifest     PolicyManifest
	Signature    string
	RegisteredBy string
}
type Decision struct {
	DecisionID         string
	Binding            ReviewBinding
	Revision           string
	PolicyDigest       string
	EvidenceDigest     string
	RevocationEpoch    uint64
	Status             string
	Revoked            bool
	IssuedAt           time.Time
	ExpiresAt          time.Time
	EvaluatorSPIFFE    string
	AssertionSignature string
}
type RiskReceipt struct {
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

func (d Decision) Receipt() RiskReceipt {
	return RiskReceipt{
		SchemaVersion: RiskEvidenceSchemaV1, DecisionID: d.DecisionID,
		TenantID: d.Binding.TenantID, OperationID: d.Binding.OperationID,
		ActionHash: d.Binding.ActionHash, PolicyVersion: d.Binding.PolicyVersion,
		Revision: d.Revision, PolicyDigest: d.PolicyDigest, EvidenceDigest: d.EvidenceDigest,
		RevocationEpoch: d.RevocationEpoch, Status: d.Status, Revoked: d.Revoked,
		IssuedAt: d.IssuedAt.UTC(), ExpiresAt: d.ExpiresAt.UTC(),
	}
}

type Store interface {
	PutPolicy(context.Context, PolicyManifest, string, string) error
	GetPolicy(context.Context, string, string) (PolicyRecord, error)
	PutDecision(context.Context, Decision) (Decision, error)
	ReadDecision(context.Context, ReviewBinding, string) (Decision, error)
	Revoke(context.Context, string, string, string, string, string, time.Time) (Decision, error)
}
type Config struct {
	TrustDomain         string
	PolicyRootPublicKey ed25519.PublicKey
	MaxDecisionTTL      time.Duration
	Now                 func() time.Time
}
type Service struct {
	cfg   Config
	store Store
}

func NewService(cfg Config, store Store) (*Service, error) {
	if !validTrustDomain(cfg.TrustDomain) || len(cfg.PolicyRootPublicKey) != ed25519.PublicKeySize ||
		store == nil || cfg.MaxDecisionTTL <= 0 || cfg.MaxDecisionTTL > 24*time.Hour || cfg.Now == nil {
		return nil, ErrInvalid
	}
	return &Service{cfg: cfg, store: store}, nil
}
func validTrustDomain(value string) bool {
	if value == "" || strings.ContainsAny(value, "/:@?#") {
		return false
	}
	u, err := url.Parse("spiffe://" + value + "/")
	return err == nil && u.Scheme == "spiffe" && u.Host == value && u.User == nil && u.Path == "/"
}
func validToken(value string) bool    { return tokenPattern.MatchString(value) }
func validTenant(value string) bool   { return tenantPattern.MatchString(value) }
func validDigest(value string) bool   { return digestPattern.MatchString(value) }
func validUUID(value string) bool     { return uuidPattern.MatchString(value) }
func validRevision(value string) bool { return validToken(value) && strings.HasPrefix(value, "risk-") }
func digestBytes(value []byte) string { sum := sha256.Sum256(value); return hex.EncodeToString(sum[:]) }
func decodeSignature(value string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(value)
	if err != nil || len(raw) != ed25519.SignatureSize {
		return nil, ErrDenied
	}
	return raw, nil
}
func (s *Service) now() time.Time { return s.cfg.Now().UTC() }

// PostgreSQL timestamptz preserves an instant at microsecond precision, not
// the signed JSON's original offset or sub-microsecond digits. Reject
// unreconstructable signed timestamps before accepting immutable evidence.
func canonicalSignedTime(value time.Time) bool {
	return !value.IsZero() && value.Equal(value.Truncate(time.Microsecond)) &&
		value.Format(time.RFC3339Nano) == value.UTC().Format(time.RFC3339Nano)
}

func (s *Service) RegisterPolicy(ctx context.Context, identity WorkloadIdentity, signed SignedPolicyManifest) error {
	if s == nil || s.store == nil || ctx == nil || ctx.Err() != nil {
		return ErrUnavailable
	}
	if identity.Role != RolePolicyAdmin ||
		identity.SPIFFEID != "spiffe://"+s.cfg.TrustDomain+"/ns/risk-authority/sa/policy-admin" {
		return ErrDenied
	}
	m := signed.Manifest
	if m.SchemaVersion != PolicySchemaV1 || !validTenant(m.TenantID) ||
		!validToken(m.PolicyVersion) || !validDigest(m.PolicyDigest) ||
		len(m.PolicyDocument) == 0 || len(m.PolicyDocument) > 64<<10 ||
		digestBytes(m.PolicyDocument) != m.PolicyDigest || !canonicalSignedTime(m.NotBefore) || !canonicalSignedTime(m.ExpiresAt) ||
		!m.ExpiresAt.After(m.NotBefore) ||
		!validEvaluatorSPIFFE(m.EvaluatorSPIFFE, s.cfg.TrustDomain, m.TenantID) {
		return ErrDenied
	}
	now := s.now()
	if now.IsZero() || now.Before(m.NotBefore) || !now.Before(m.ExpiresAt) {
		return ErrDenied
	}
	pub, err := base64.StdEncoding.DecodeString(m.EvaluatorPublicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return ErrDenied
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return ErrUnavailable
	}
	sig, err := decodeSignature(signed.Signature)
	if err != nil || !ed25519.Verify(s.cfg.PolicyRootPublicKey, raw, sig) {
		return ErrDenied
	}
	if err := s.store.PutPolicy(ctx, m, signed.Signature, identity.SPIFFEID); err != nil {
		return classifyStoreError(err)
	}
	return nil
}
func validEvaluatorSPIFFE(identity, trustDomain, tenant string) bool {
	parsed, err := parseSPIFFEIdentity(identity, trustDomain)
	return err == nil && parsed.Role == RoleRiskEvaluator && parsed.TenantID == tenant
}

func (s *Service) Evaluate(ctx context.Context, identity WorkloadIdentity, signed SignedEvaluation) (Decision, error) {
	var zero Decision
	if s == nil || s.store == nil || ctx == nil || ctx.Err() != nil {
		return zero, ErrUnavailable
	}
	a := signed.Assertion
	if identity.Role != RoleRiskEvaluator || !validTenant(identity.TenantID) ||
		identity.TenantID != a.TenantID || !validEvaluatorSPIFFE(identity.SPIFFEID, s.cfg.TrustDomain, identity.TenantID) ||
		a.SchemaVersion != EvaluationSchemaV1 || !validUUID(a.AssertionID) ||
		!validTenant(a.TenantID) || !validToken(a.OperationID) || !validDigest(a.ActionHash) ||
		!validToken(a.PolicyVersion) || !validDigest(a.PolicyDigest) || !validDigest(a.EvidenceDigest) ||
		(a.Status != StatusAllow && a.Status != StatusDeny && a.Status != StatusReviewRequired) {
		return zero, ErrDenied
	}
	record, err := s.store.GetPolicy(ctx, a.TenantID, a.PolicyVersion)
	if err != nil {
		return zero, classifyStoreError(err)
	}
	if !verifyStoredPolicySignature(s.cfg.PolicyRootPublicKey, record) {
		return zero, ErrDenied
	}
	m := record.Manifest
	if m.TenantID != a.TenantID || m.PolicyVersion != a.PolicyVersion ||
		m.PolicyDigest != a.PolicyDigest || m.EvaluatorSPIFFE != identity.SPIFFEID {
		return zero, ErrDenied
	}
	now := s.now()
	if now.IsZero() || now.Before(m.NotBefore) || !now.Before(m.ExpiresAt) ||
		!canonicalSignedTime(a.IssuedAt) || !canonicalSignedTime(a.ExpiresAt) || a.IssuedAt.After(now) || a.IssuedAt.Before(m.NotBefore) ||
		!a.ExpiresAt.After(now) || !a.ExpiresAt.After(a.IssuedAt) ||
		a.ExpiresAt.After(m.ExpiresAt) || a.ExpiresAt.Sub(a.IssuedAt) > s.cfg.MaxDecisionTTL {
		return zero, ErrDenied
	}
	pub, err := base64.StdEncoding.DecodeString(m.EvaluatorPublicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return zero, ErrDenied
	}
	raw, err := json.Marshal(a)
	if err != nil {
		return zero, ErrUnavailable
	}
	sig, err := decodeSignature(signed.Signature)
	if err != nil || !ed25519.Verify(ed25519.PublicKey(pub), raw, sig) {
		return zero, ErrDenied
	}
	decision := Decision{
		DecisionID: a.AssertionID,
		Binding:    ReviewBinding{TenantID: a.TenantID, OperationID: a.OperationID, ActionHash: a.ActionHash, PolicyVersion: a.PolicyVersion},
		Revision:   "risk-" + a.AssertionID, PolicyDigest: a.PolicyDigest, EvidenceDigest: a.EvidenceDigest,
		RevocationEpoch: 1, Status: a.Status, IssuedAt: a.IssuedAt.UTC().Truncate(time.Microsecond),
		ExpiresAt: a.ExpiresAt.UTC().Truncate(time.Microsecond), EvaluatorSPIFFE: identity.SPIFFEID,
		AssertionSignature: signed.Signature,
	}
	if !decision.ExpiresAt.After(decision.IssuedAt) || decision.IssuedAt.After(now) || !decision.ExpiresAt.After(now) {
		return zero, ErrDenied
	}
	stored, err := s.store.PutDecision(ctx, decision)
	if err != nil {
		return zero, classifyStoreError(err)
	}
	return stored, nil
}

func (s *Service) ReadCurrent(ctx context.Context, identity WorkloadIdentity, request ReadRequest) (Decision, error) {
	var zero Decision
	if s == nil || s.store == nil || ctx == nil || ctx.Err() != nil {
		return zero, ErrUnavailable
	}
	if identity.Role != RoleRiskReader || !validTenant(identity.TenantID) ||
		!validReaderSPIFFE(identity.SPIFFEID, s.cfg.TrustDomain, identity.TenantID) ||
		request.SchemaVersion != ReadRequestSchemaV1 || request.TenantID != identity.TenantID ||
		!validToken(request.OperationID) || !validDigest(request.ActionHash) ||
		!validToken(request.PolicyVersion) || !validRevision(request.ExpectedRevision) {
		return zero, ErrDenied
	}
	binding := ReviewBinding{TenantID: identity.TenantID, OperationID: request.OperationID, ActionHash: request.ActionHash, PolicyVersion: request.PolicyVersion}
	decision, err := s.store.ReadDecision(ctx, binding, request.ExpectedRevision)
	if err != nil {
		return zero, classifyStoreError(err)
	}
	if decision.Binding != binding || decision.Revision != request.ExpectedRevision {
		return zero, ErrDenied
	}
	return decision, nil
}

func (s *Service) Revoke(ctx context.Context, identity WorkloadIdentity, request RevokeRequest) (Decision, error) {
	var zero Decision
	if s == nil || s.store == nil || ctx == nil || ctx.Err() != nil {
		return zero, ErrUnavailable
	}
	if identity.Role != RoleRiskRevoker || !validTenant(identity.TenantID) ||
		!validRevokerSPIFFE(identity.SPIFFEID, s.cfg.TrustDomain, identity.TenantID) ||
		request.SchemaVersion != RevokeRequestSchemaV1 || request.TenantID != identity.TenantID ||
		!validUUID(request.DecisionID) || !validRevision(request.ExpectedRevision) || !validDigest(request.ReasonDigest) {
		return zero, ErrDenied
	}
	now := s.now()
	if now.IsZero() {
		return zero, ErrUnavailable
	}
	decision, err := s.store.Revoke(ctx, identity.TenantID, request.DecisionID, request.ExpectedRevision,
		identity.SPIFFEID, request.ReasonDigest, now)
	if err != nil {
		return zero, classifyStoreError(err)
	}
	if !decision.Revoked || decision.RevocationEpoch < 2 || decision.Binding.TenantID != identity.TenantID {
		return zero, ErrDenied
	}
	return decision, nil
}

func validReaderSPIFFE(identity, domain, tenant string) bool {
	parsed, err := parseSPIFFEIdentity(identity, domain)
	return err == nil && parsed.Role == RoleRiskReader && parsed.TenantID == tenant
}
func validRevokerSPIFFE(identity, domain, tenant string) bool {
	parsed, err := parseSPIFFEIdentity(identity, domain)
	return err == nil && parsed.Role == RoleRiskRevoker && parsed.TenantID == tenant
}
func parseSPIFFEIdentity(value, trustDomain string) (WorkloadIdentity, error) {
	var zero WorkloadIdentity
	u, err := url.Parse(value)
	if err != nil || u.Scheme != "spiffe" || u.Host != trustDomain || u.User != nil ||
		u.Opaque != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Port() != "" {
		return zero, ErrDenied
	}
	parts := strings.Split(u.Path, "/")
	if len(parts) != 5 || parts[0] != "" || parts[1] != "ns" || parts[3] != "sa" || !validToken(parts[4]) {
		return zero, ErrDenied
	}
	if parts[2] == "risk-authority" && parts[4] == RolePolicyAdmin {
		return WorkloadIdentity{SPIFFEID: value, Role: RolePolicyAdmin}, nil
	}
	if !validTenant(parts[2]) {
		return zero, ErrDenied
	}
	identity := WorkloadIdentity{SPIFFEID: value, TenantID: parts[2]}
	switch parts[4] {
	case RoleRiskEvaluator:
		identity.Role = RoleRiskEvaluator
	case RoleRiskReader:
		identity.Role = RoleRiskReader
	case RoleRiskRevoker:
		identity.Role = RoleRiskRevoker
	default:
		return zero, ErrDenied
	}
	return identity, nil
}
func classifyStoreError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, ErrDenied), errors.Is(err, ErrInvalid):
		return ErrDenied
	case errors.Is(err, ErrNotFound):
		return ErrNotFound
	case errors.Is(err, ErrConflict):
		return ErrConflict
	default:
		return ErrUnavailable
	}
}
func verifyStoredPolicySignature(root ed25519.PublicKey, record PolicyRecord) bool {
	raw, err := json.Marshal(record.Manifest)
	if err != nil {
		return false
	}
	sig, err := decodeSignature(record.Signature)
	return err == nil && ed25519.Verify(root, raw, sig) &&
		digestBytes(record.Manifest.PolicyDocument) == record.Manifest.PolicyDigest
}

// HTTP API

func NewHandler(service *Service) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if service == nil || r == nil || r.URL == nil || r.URL.RawQuery != "" || r.URL.Fragment != "" {
			writeError(w, ErrInvalid)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if r.TLS == nil || !r.TLS.HandshakeComplete || r.TLS.Version != tls.VersionTLS13 || len(r.TLS.VerifiedChains) == 0 {
			w.Header().Set("Cache-Control", "no-store")
			http.Error(w, "verified mutual TLS required", http.StatusUnauthorized)
			return
		}
		identity, err := requestIdentity(r, service.cfg.TrustDomain)
		if err != nil {
			writeError(w, ErrDenied)
			return
		}
		if r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Content-Encoding") != "" {
			writeError(w, ErrInvalid)
			return
		}
		switch r.URL.Path {
		case PolicyRegisterPath:
			var request SignedPolicyManifest
			if err := decodeRequest(w, r, &request); err != nil {
				writeError(w, err)
				return
			}
			if err := service.RegisterPolicy(r.Context(), identity, request); err != nil {
				writeError(w, err)
				return
			}
			writeJSON(w, http.StatusCreated, map[string]string{"status": "registered"})
		case EvaluatePath:
			var request SignedEvaluation
			if err := decodeRequest(w, r, &request); err != nil {
				writeError(w, err)
				return
			}
			decision, err := service.Evaluate(r.Context(), identity, request)
			if err != nil {
				writeError(w, err)
				return
			}
			writeJSON(w, http.StatusCreated, decision.Receipt())
		case ReadPath:
			var request ReadRequest
			if err := decodeRequest(w, r, &request); err != nil {
				writeError(w, err)
				return
			}
			decision, err := service.ReadCurrent(r.Context(), identity, request)
			if err != nil {
				writeError(w, err)
				return
			}
			writeJSON(w, http.StatusOK, decision.Receipt())
		case RevokePath:
			var request RevokeRequest
			if err := decodeRequest(w, r, &request); err != nil {
				writeError(w, err)
				return
			}
			decision, err := service.Revoke(r.Context(), identity, request)
			if err != nil {
				writeError(w, err)
				return
			}
			writeJSON(w, http.StatusOK, decision.Receipt())
		default:
			http.NotFound(w, r)
		}
	})
}
func requestIdentity(r *http.Request, trustDomain string) (WorkloadIdentity, error) {
	var zero WorkloadIdentity
	if r == nil || r.TLS == nil || !r.TLS.HandshakeComplete || r.TLS.Version != tls.VersionTLS13 ||
		len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 {
		return zero, ErrDenied
	}
	leaf := r.TLS.PeerCertificates[0]
	if leaf == nil || leaf.IsCA || len(leaf.URIs) != 1 || leaf.URIs[0] == nil ||
		leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return zero, ErrDenied
	}
	now := time.Now()
	if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return zero, ErrDenied
	}
	clientAuth := false
	for _, usage := range leaf.ExtKeyUsage {
		if usage == x509.ExtKeyUsageClientAuth {
			clientAuth = true
			break
		}
	}
	if !clientAuth {
		return zero, ErrDenied
	}
	verified := false
	for _, chain := range r.TLS.VerifiedChains {
		if len(chain) > 0 && chain[0] != nil && chain[0].Equal(leaf) {
			verified = true
			break
		}
	}
	if !verified {
		return zero, ErrDenied
	}
	return parseSPIFFEIdentity(leaf.URIs[0].String(), trustDomain)
}
func decodeRequest(w http.ResponseWriter, r *http.Request, target any) error {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRequestBytes))
	if err != nil || len(raw) == 0 {
		return ErrInvalid
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return ErrInvalid
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return ErrInvalid
	}
	canonical, err := json.Marshal(target)
	if err != nil || !bytes.Equal(canonical, raw) {
		return ErrInvalid
	}
	return nil
}
func writeJSON(w http.ResponseWriter, status int, value any) {
	raw, err := json.Marshal(value)
	if err != nil {
		writeError(w, ErrUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(raw)
}
func writeError(w http.ResponseWriter, err error) {
	w.Header().Set("Cache-Control", "no-store")
	switch {
	case errors.Is(err, ErrInvalid):
		http.Error(w, "invalid request", http.StatusBadRequest)
	case errors.Is(err, ErrDenied):
		http.Error(w, "risk authority denied", http.StatusForbidden)
	case errors.Is(err, ErrNotFound):
		http.Error(w, "not found", http.StatusNotFound)
	case errors.Is(err, ErrConflict):
		http.Error(w, "revision conflict", http.StatusConflict)
	default:
		http.Error(w, "risk authority unavailable", http.StatusServiceUnavailable)
	}
}

// mTLS listener

func NewMTLSHTTPServer(address string, handler http.Handler, certificate tls.Certificate, clientCAs *x509.CertPool, expectedServerSPIFFE string) (*http.Server, error) {
	if strings.TrimSpace(address) == "" || handler == nil || clientCAs == nil || len(clientCAs.Subjects()) == 0 {
		return nil, ErrInvalid
	}
	if _, _, err := net.SplitHostPort(address); err != nil {
		return nil, fmt.Errorf("%w: listen address", ErrInvalid)
	}
	if !validServerSPIFFE(expectedServerSPIFFE) || len(certificate.Certificate) == 0 || certificate.PrivateKey == nil {
		return nil, ErrInvalid
	}
	leaf, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil {
		return nil, ErrInvalid
	}
	now := time.Now()
	if leaf.IsCA || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) ||
		leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 || len(leaf.URIs) != 1 || leaf.URIs[0] == nil ||
		leaf.URIs[0].String() != expectedServerSPIFFE {
		return nil, ErrInvalid
	}
	serverAuth := false
	for _, usage := range leaf.ExtKeyUsage {
		if usage == x509.ExtKeyUsageServerAuth {
			serverAuth = true
			break
		}
	}
	if !serverAuth {
		return nil, ErrInvalid
	}
	signer, ok := certificate.PrivateKey.(crypto.Signer)
	if !ok {
		return nil, ErrInvalid
	}
	certPublic, err := x509.MarshalPKIXPublicKey(leaf.PublicKey)
	if err != nil {
		return nil, ErrInvalid
	}
	keyPublic, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil || !bytes.Equal(certPublic, keyPublic) {
		return nil, ErrInvalid
	}
	return &http.Server{
		Addr: address, Handler: requireVerifiedClientTLS(handler),
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert,
			ClientCAs: clientCAs.Clone(), Certificates: []tls.Certificate{certificate}, NextProtos: []string{"h2", "http/1.1"}},
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 15 * time.Second,
		IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10,
	}, nil
}
func validServerSPIFFE(identity string) bool {
	u, err := url.Parse(identity)
	return err == nil && u.Scheme == "spiffe" && u.Host != "" && u.User == nil && u.Opaque == "" &&
		u.RawQuery == "" && u.Fragment == "" && u.Path == "/ns/risk-authority/sa/api"
}
func requireVerifiedClientTLS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r == nil || r.TLS == nil || !r.TLS.HandshakeComplete || r.TLS.Version < tls.VersionTLS13 ||
			len(r.TLS.PeerCertificates) == 0 || len(r.TLS.VerifiedChains) == 0 {
			w.Header().Set("Cache-Control", "no-store")
			http.Error(w, "verified mutual TLS required", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// PostgreSQL append-only store

type Postgres struct {
	db     *sql.DB
	schema string
	q      string
}

const migrationFingerprint = "b6f2d9e0bfc95d0fbd0cb9bba0b11d0e4a4fefed2f51c5a9b3d0e6b8c5a6f001"

func NewPostgres(db *sql.DB, schema string) (*Postgres, error) {
	if db == nil || !schemaPattern.MatchString(schema) || strings.HasPrefix(schema, "pg_") || schema == "information_schema" {
		return nil, ErrInvalid
	}
	return &Postgres{db: db, schema: schema, q: "\"" + schema + "\""}, nil
}
func (p *Postgres) Migrate(ctx context.Context) error {
	if p == nil || p.db == nil || ctx == nil || ctx.Err() != nil {
		return ErrUnavailable
	}
	tx, err := p.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, "SET LOCAL search_path = pg_catalog"); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended($1,0))", "engageguard-risk-authority:"+p.schema); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "CREATE SCHEMA IF NOT EXISTS "+p.q); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS `+p.q+`.risk_schema_migrations (
		version integer PRIMARY KEY CHECK(version=1), checksum text NOT NULL CHECK(checksum ~ '^[0-9a-f]{64}$'),
		installed_at timestamptz NOT NULL)`); err != nil {
		return err
	}
	var count int
	if err = tx.QueryRowContext(ctx, "SELECT count(*) FROM "+p.q+".risk_schema_migrations").Scan(&count); err != nil {
		return err
	}
	if count == 0 {
		ddl := []string{
			`CREATE TABLE ` + p.q + `.risk_policy_versions (
				tenant_id text NOT NULL, policy_version text NOT NULL,
				policy_digest text NOT NULL CHECK(policy_digest ~ '^[0-9a-f]{64}$'),
				evaluator_spiffe_id text NOT NULL, evaluator_public_key text NOT NULL,
				policy_document bytea NOT NULL CHECK(octet_length(policy_document) BETWEEN 1 AND 65536),
				not_before timestamptz NOT NULL, expires_at timestamptz NOT NULL CHECK(expires_at>not_before),
				signature text NOT NULL, registered_by text NOT NULL, registered_at timestamptz NOT NULL,
				PRIMARY KEY(tenant_id,policy_version))`,
			`CREATE TABLE ` + p.q + `.risk_decisions (
				decision_id text PRIMARY KEY, tenant_id text NOT NULL, operation_id text NOT NULL,
				action_hash text NOT NULL CHECK(action_hash ~ '^[0-9a-f]{64}$'),
				policy_version text NOT NULL, revision text NOT NULL,
				policy_digest text NOT NULL CHECK(policy_digest ~ '^[0-9a-f]{64}$'),
				evidence_digest text NOT NULL CHECK(evidence_digest ~ '^[0-9a-f]{64}$'),
				revocation_epoch bigint NOT NULL CHECK(revocation_epoch=1),
				status text NOT NULL CHECK(status IN ('ALLOW','DENY','REVIEW_REQUIRED')),
				issued_at timestamptz NOT NULL, expires_at timestamptz NOT NULL CHECK(expires_at>issued_at),
				evaluator_spiffe_id text NOT NULL, assertion_signature text NOT NULL,
				UNIQUE(tenant_id,operation_id,action_hash,policy_version,revision),
				UNIQUE(decision_id,tenant_id),
				FOREIGN KEY(tenant_id,policy_version) REFERENCES ` + p.q + `.risk_policy_versions(tenant_id,policy_version))`,
			`CREATE TABLE ` + p.q + `.risk_revocations (
				decision_id text PRIMARY KEY, tenant_id text NOT NULL,
				revocation_epoch bigint NOT NULL CHECK(revocation_epoch=2),
				revoked_by text NOT NULL, reason_digest text NOT NULL CHECK(reason_digest ~ '^[0-9a-f]{64}$'),
				revoked_at timestamptz NOT NULL,
				FOREIGN KEY(decision_id,tenant_id) REFERENCES ` + p.q + `.risk_decisions(decision_id,tenant_id))`,
			`CREATE OR REPLACE FUNCTION ` + p.q + `.risk_reject_rewrite() RETURNS trigger
			 LANGUAGE plpgsql SET search_path=pg_catalog AS $$
			 BEGIN RAISE EXCEPTION 'Risk Authority history is append-only'; END;
			 $$`,
			"CREATE TRIGGER risk_policy_immutable BEFORE UPDATE OR DELETE ON " + p.q + ".risk_policy_versions FOR EACH ROW EXECUTE FUNCTION " + p.q + ".risk_reject_rewrite()",
			"CREATE TRIGGER risk_decision_immutable BEFORE UPDATE OR DELETE ON " + p.q + ".risk_decisions FOR EACH ROW EXECUTE FUNCTION " + p.q + ".risk_reject_rewrite()",
			"CREATE TRIGGER risk_revocation_immutable BEFORE UPDATE OR DELETE ON " + p.q + ".risk_revocations FOR EACH ROW EXECUTE FUNCTION " + p.q + ".risk_reject_rewrite()",
			"CREATE TRIGGER risk_migration_immutable BEFORE UPDATE OR DELETE ON " + p.q + ".risk_schema_migrations FOR EACH ROW EXECUTE FUNCTION " + p.q + ".risk_reject_rewrite()",
			"INSERT INTO " + p.q + ".risk_schema_migrations(version,checksum,installed_at) VALUES(1,$1,pg_catalog.clock_timestamp())",
		}
		for i, statement := range ddl {
			if i == len(ddl)-1 {
				_, err = tx.ExecContext(ctx, statement, migrationFingerprint)
			} else {
				_, err = tx.ExecContext(ctx, statement)
			}
			if err != nil {
				return fmt.Errorf("install risk authority schema statement %d: %w", i+1, err)
			}
		}
	}
	if err = verifyRiskCatalog(ctx, tx, p.schema, p.q); err != nil {
		return err
	}
	return tx.Commit()
}
func (p *Postgres) VerifySchema(ctx context.Context) error {
	if p == nil || p.db == nil || ctx == nil || ctx.Err() != nil {
		return ErrUnavailable
	}
	tx, err := p.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, "SET LOCAL search_path = pg_catalog"); err != nil {
		return err
	}
	if err = verifyRiskCatalog(ctx, tx, p.schema, p.q); err != nil {
		return err
	}
	return tx.Commit()
}

type riskCatalogTx interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func verifyRiskCatalog(ctx context.Context, tx riskCatalogTx, schema, quoted string) error {
	var version int
	var fingerprint string
	if err := tx.QueryRowContext(ctx, "SELECT version,checksum FROM "+quoted+".risk_schema_migrations ORDER BY version DESC LIMIT 1").Scan(&version, &fingerprint); err != nil {
		return fmt.Errorf("%w: migration ledger: %v", ErrSchemaDrift, err)
	}
	if version != 1 || fingerprint != migrationFingerprint {
		return ErrSchemaDrift
	}
	var relations int
	err := tx.QueryRowContext(ctx, `SELECT count(*) FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
		WHERE n.nspname=$1 AND c.relname IN ('risk_schema_migrations','risk_policy_versions','risk_decisions','risk_revocations')
		AND c.relkind='r' AND c.relpersistence='p' AND NOT c.relrowsecurity AND NOT c.relforcerowsecurity`, schema).Scan(&relations)
	if err != nil || relations != 4 {
		return fmt.Errorf("%w: expected four pinned permanent tables: %v", ErrSchemaDrift, err)
	}
	var triggers int
	err = tx.QueryRowContext(ctx, `SELECT count(*) FROM pg_catalog.pg_trigger t JOIN pg_catalog.pg_class c ON c.oid=t.tgrelid
		JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=$1 AND NOT t.tgisinternal
		AND t.tgname IN ('risk_policy_immutable','risk_decision_immutable','risk_revocation_immutable','risk_migration_immutable')
		AND t.tgenabled IN ('O','A')`, schema).Scan(&triggers)
	if err != nil || triggers != 4 {
		return fmt.Errorf("%w: expected four append-only triggers: %v", ErrSchemaDrift, err)
	}
	var functionOK bool
	err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
		WHERE n.nspname=$1 AND p.proname='risk_reject_rewrite' AND p.pronargs=0
		AND p.prorettype='pg_catalog.trigger'::regtype AND p.proconfig=ARRAY['search_path=pg_catalog']
		AND p.prosrc LIKE '%Risk Authority history is append-only%')`, schema).Scan(&functionOK)
	if err != nil || !functionOK {
		return fmt.Errorf("%w: append-only trigger function drift: %v", ErrSchemaDrift, err)
	}
	return nil
}
func (p *Postgres) PutPolicy(ctx context.Context, m PolicyManifest, signature, registeredBy string) error {
	if p == nil || p.db == nil || ctx == nil || ctx.Err() != nil || !validTenant(m.TenantID) ||
		!validToken(m.PolicyVersion) || !validDigest(m.PolicyDigest) || !validToken(registeredBy) ||
		len(m.PolicyDocument) == 0 || len(m.PolicyDocument) > 64<<10 {
		return ErrInvalid
	}
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, "SET LOCAL search_path = pg_catalog"); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, "INSERT INTO "+p.q+".risk_policy_versions(tenant_id,policy_version,policy_digest,evaluator_spiffe_id,evaluator_public_key,policy_document,not_before,expires_at,signature,registered_by,registered_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,pg_catalog.clock_timestamp()) ON CONFLICT(tenant_id,policy_version) DO NOTHING",
		m.TenantID, m.PolicyVersion, m.PolicyDigest, m.EvaluatorSPIFFE, m.EvaluatorPublicKey, m.PolicyDocument, m.NotBefore.UTC(), m.ExpiresAt.UTC(), signature, registeredBy)
	if err != nil {
		return err
	}
	var old PolicyRecord
	var document []byte
	err = tx.QueryRowContext(ctx, "SELECT policy_digest,evaluator_spiffe_id,evaluator_public_key,policy_document,not_before,expires_at,signature,registered_by FROM "+p.q+".risk_policy_versions WHERE tenant_id=$1 AND policy_version=$2",
		m.TenantID, m.PolicyVersion).Scan(&old.Manifest.PolicyDigest, &old.Manifest.EvaluatorSPIFFE, &old.Manifest.EvaluatorPublicKey, &document,
		&old.Manifest.NotBefore, &old.Manifest.ExpiresAt, &old.Signature, &old.RegisteredBy)
	if err != nil {
		return err
	}
	old.Manifest.SchemaVersion, old.Manifest.TenantID, old.Manifest.PolicyVersion = PolicySchemaV1, m.TenantID, m.PolicyVersion
	old.Manifest.PolicyDocument = document
	if !samePolicyRecord(old, PolicyRecord{Manifest: m, Signature: signature, RegisteredBy: registeredBy}) {
		return ErrConflict
	}
	return tx.Commit()
}
func samePolicyRecord(a, b PolicyRecord) bool {
	return a.Manifest.SchemaVersion == b.Manifest.SchemaVersion && a.Manifest.TenantID == b.Manifest.TenantID &&
		a.Manifest.PolicyVersion == b.Manifest.PolicyVersion && a.Manifest.PolicyDigest == b.Manifest.PolicyDigest &&
		a.Manifest.EvaluatorSPIFFE == b.Manifest.EvaluatorSPIFFE && a.Manifest.EvaluatorPublicKey == b.Manifest.EvaluatorPublicKey &&
		bytes.Equal(a.Manifest.PolicyDocument, b.Manifest.PolicyDocument) && a.Manifest.NotBefore.Equal(b.Manifest.NotBefore) &&
		a.Manifest.ExpiresAt.Equal(b.Manifest.ExpiresAt) && a.Signature == b.Signature && a.RegisteredBy == b.RegisteredBy
}
func (p *Postgres) GetPolicy(ctx context.Context, tenant, version string) (PolicyRecord, error) {
	var record PolicyRecord
	if p == nil || p.db == nil || ctx == nil || ctx.Err() != nil || !validTenant(tenant) || !validToken(version) {
		return record, ErrInvalid
	}
	var document []byte
	err := p.db.QueryRowContext(ctx, "SELECT policy_digest,evaluator_spiffe_id,evaluator_public_key,policy_document,not_before,expires_at,signature,registered_by FROM "+p.q+".risk_policy_versions WHERE tenant_id=$1 AND policy_version=$2",
		tenant, version).Scan(&record.Manifest.PolicyDigest, &record.Manifest.EvaluatorSPIFFE, &record.Manifest.EvaluatorPublicKey, &document,
		&record.Manifest.NotBefore, &record.Manifest.ExpiresAt, &record.Signature, &record.RegisteredBy)
	if errors.Is(err, sql.ErrNoRows) {
		return PolicyRecord{}, ErrNotFound
	}
	if err != nil {
		return PolicyRecord{}, err
	}
	record.Manifest.SchemaVersion, record.Manifest.TenantID, record.Manifest.PolicyVersion = PolicySchemaV1, tenant, version
	record.Manifest.PolicyDocument = document
	// The signable contract uses UTC. Drivers may decode timestamptz into the
	// process timezone (or a configured scan location). Restore the canonical
	// representation before re-verifying the original policy signature.
	record.Manifest.NotBefore, record.Manifest.ExpiresAt = record.Manifest.NotBefore.UTC(), record.Manifest.ExpiresAt.UTC()
	return record, nil
}
func (p *Postgres) PutDecision(ctx context.Context, d Decision) (Decision, error) {
	if p == nil || p.db == nil || ctx == nil || ctx.Err() != nil || !validUUID(d.DecisionID) ||
		!validTenant(d.Binding.TenantID) || !validToken(d.Binding.OperationID) || !validDigest(d.Binding.ActionHash) ||
		!validToken(d.Binding.PolicyVersion) || !validRevision(d.Revision) || !validDigest(d.PolicyDigest) ||
		!validDigest(d.EvidenceDigest) || d.RevocationEpoch != 1 || d.Revoked ||
		(d.Status != StatusAllow && d.Status != StatusDeny && d.Status != StatusReviewRequired) ||
		d.IssuedAt.IsZero() || !d.ExpiresAt.After(d.IssuedAt) || !validToken(d.EvaluatorSPIFFE) ||
		!validToken(d.AssertionSignature) {
		return Decision{}, ErrInvalid
	}
	_, err := p.db.ExecContext(ctx, "INSERT INTO "+p.q+".risk_decisions(decision_id,tenant_id,operation_id,action_hash,policy_version,revision,policy_digest,evidence_digest,revocation_epoch,status,issued_at,expires_at,evaluator_spiffe_id,assertion_signature) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14) ON CONFLICT(decision_id) DO NOTHING",
		d.DecisionID, d.Binding.TenantID, d.Binding.OperationID, d.Binding.ActionHash, d.Binding.PolicyVersion, d.Revision,
		d.PolicyDigest, d.EvidenceDigest, d.RevocationEpoch, d.Status, d.IssuedAt.UTC(), d.ExpiresAt.UTC(), d.EvaluatorSPIFFE, d.AssertionSignature)
	if err != nil {
		return Decision{}, err
	}
	stored, err := p.readByID(ctx, d.Binding.TenantID, d.DecisionID)
	if err != nil {
		return Decision{}, err
	}
	if !sameDecision(stored, d) {
		return Decision{}, ErrConflict
	}
	return stored, nil
}
func sameDecision(a, b Decision) bool {
	return a.DecisionID == b.DecisionID && a.Binding == b.Binding && a.Revision == b.Revision &&
		a.PolicyDigest == b.PolicyDigest && a.EvidenceDigest == b.EvidenceDigest &&
		a.RevocationEpoch == b.RevocationEpoch && a.Status == b.Status && a.Revoked == b.Revoked &&
		a.IssuedAt.Equal(b.IssuedAt) && a.ExpiresAt.Equal(b.ExpiresAt) &&
		a.EvaluatorSPIFFE == b.EvaluatorSPIFFE && a.AssertionSignature == b.AssertionSignature
}
func (p *Postgres) ReadDecision(ctx context.Context, b ReviewBinding, revision string) (Decision, error) {
	if p == nil || p.db == nil || ctx == nil || ctx.Err() != nil {
		return Decision{}, ErrUnavailable
	}
	if !validTenant(b.TenantID) || !validToken(b.OperationID) || !validDigest(b.ActionHash) ||
		!validToken(b.PolicyVersion) || !validRevision(revision) {
		return Decision{}, ErrInvalid
	}
	d, err := p.readBound(ctx, b, revision)
	if errors.Is(err, sql.ErrNoRows) {
		var exists bool
		check := p.db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM "+p.q+".risk_decisions WHERE tenant_id=$1 AND operation_id=$2 AND action_hash=$3 AND policy_version=$4)",
			b.TenantID, b.OperationID, b.ActionHash, b.PolicyVersion).Scan(&exists)
		if check != nil {
			return Decision{}, check
		}
		if exists {
			return Decision{}, ErrConflict
		}
		return Decision{}, ErrNotFound
	}
	return d, err
}
func (p *Postgres) readBound(ctx context.Context, b ReviewBinding, revision string) (Decision, error) {
	var d Decision
	var epoch int64
	var revoked bool
	err := p.db.QueryRowContext(ctx, `SELECT d.decision_id,d.tenant_id,d.operation_id,d.action_hash,d.policy_version,d.revision,
		d.policy_digest,d.evidence_digest,COALESCE(r.revocation_epoch,d.revocation_epoch),d.status,d.issued_at,d.expires_at,
		d.evaluator_spiffe_id,d.assertion_signature,(r.decision_id IS NOT NULL)
		FROM `+p.q+`.risk_decisions d LEFT JOIN `+p.q+`.risk_revocations r ON r.decision_id=d.decision_id
		WHERE d.tenant_id=$1 AND d.operation_id=$2 AND d.action_hash=$3 AND d.policy_version=$4 AND d.revision=$5`,
		b.TenantID, b.OperationID, b.ActionHash, b.PolicyVersion, revision).Scan(
		&d.DecisionID, &d.Binding.TenantID, &d.Binding.OperationID, &d.Binding.ActionHash, &d.Binding.PolicyVersion,
		&d.Revision, &d.PolicyDigest, &d.EvidenceDigest, &epoch, &d.Status, &d.IssuedAt, &d.ExpiresAt,
		&d.EvaluatorSPIFFE, &d.AssertionSignature, &revoked)
	if err != nil {
		return Decision{}, err
	}
	if epoch < 1 {
		return Decision{}, ErrSchemaDrift
	}
	d.RevocationEpoch, d.Revoked = uint64(epoch), revoked
	d.IssuedAt, d.ExpiresAt = d.IssuedAt.UTC(), d.ExpiresAt.UTC()
	return d, nil
}
func (p *Postgres) readByID(ctx context.Context, tenant, id string) (Decision, error) {
	var b ReviewBinding
	var revision string
	err := p.db.QueryRowContext(ctx, "SELECT tenant_id,operation_id,action_hash,policy_version,revision FROM "+p.q+".risk_decisions WHERE tenant_id=$1 AND decision_id=$2",
		tenant, id).Scan(&b.TenantID, &b.OperationID, &b.ActionHash, &b.PolicyVersion, &revision)
	if errors.Is(err, sql.ErrNoRows) {
		return Decision{}, ErrNotFound
	}
	if err != nil {
		return Decision{}, err
	}
	return p.readBound(ctx, b, revision)
}
func (p *Postgres) Revoke(ctx context.Context, tenant, id, revision, revokedBy, reasonDigest string, now time.Time) (Decision, error) {
	if p == nil || p.db == nil || ctx == nil || ctx.Err() != nil || !validTenant(tenant) || !validUUID(id) ||
		!validRevision(revision) || !validToken(revokedBy) || !validDigest(reasonDigest) || now.IsZero() {
		return Decision{}, ErrInvalid
	}
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return Decision{}, err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, "SET LOCAL search_path = pg_catalog"); err != nil {
		return Decision{}, err
	}
	var b ReviewBinding
	var actualRevision string
	err = tx.QueryRowContext(ctx, "SELECT tenant_id,operation_id,action_hash,policy_version,revision FROM "+p.q+".risk_decisions WHERE tenant_id=$1 AND decision_id=$2 FOR UPDATE",
		tenant, id).Scan(&b.TenantID, &b.OperationID, &b.ActionHash, &b.PolicyVersion, &actualRevision)
	if errors.Is(err, sql.ErrNoRows) {
		return Decision{}, ErrNotFound
	}
	if err != nil {
		return Decision{}, err
	}
	if actualRevision != revision {
		return Decision{}, ErrConflict
	}
	var oldBy, oldReason string
	err = tx.QueryRowContext(ctx, "SELECT revoked_by,reason_digest FROM "+p.q+".risk_revocations WHERE decision_id=$1", id).Scan(&oldBy, &oldReason)
	if err == nil {
		if oldBy != revokedBy || oldReason != reasonDigest {
			return Decision{}, ErrConflict
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return Decision{}, err
	} else {
		_, err = tx.ExecContext(ctx, "INSERT INTO "+p.q+".risk_revocations(decision_id,tenant_id,revocation_epoch,revoked_by,reason_digest,revoked_at) VALUES($1,$2,2,$3,$4,$5)",
			id, tenant, revokedBy, reasonDigest, now.UTC())
		if err != nil {
			return Decision{}, err
		}
	}
	if err = tx.Commit(); err != nil {
		return Decision{}, fmt.Errorf("%w: revoke commit outcome unknown: %v", ErrUnavailable, err)
	}
	return p.readBound(ctx, b, revision)
}
