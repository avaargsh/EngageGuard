package issuer

import (
	"bytes"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	riskReadRequestSchema = "engageguard.risk-read-request.v1"
	riskEvidenceSchema    = "engageguard.risk-evidence.v1"
	riskReadPath          = "/internal/v1/risk-decisions:read"
	maxRiskReceiptBytes   = 16 << 10
	maxRiskHeaderBytes    = 16 << 10
)

// RiskReaderConfig pins both workload identities and the tenant namespace.
// A client credential is tenant-scoped: its SPIFFE namespace must equal TenantID.
// The Risk Authority must independently map that exact client SPIFFE ID to the
// same tenant; request JSON is never an identity credential.
type RiskReaderConfig struct {
	Origin               string
	ExpectedServerSPIFFE string
	ExpectedClientSPIFFE string
	TenantID             string
	Roots                *x509.CertPool
	Credential           tls.Certificate
}

// MTLSCurrentRiskReader is a fresh, tenant-scoped read-only adapter for the
// independent Risk Authority. It never caches positive decisions and cannot
// issue Permits or dispatch effects.
type MTLSCurrentRiskReader struct {
	origin string
	tenant string
	client *http.Client
}

var _ CurrentRiskReader = (*MTLSCurrentRiskReader)(nil)

type riskReadRequest struct {
	SchemaVersion    string `json:"schema_version"`
	TenantID         string `json:"tenant_id"`
	OperationID      string `json:"operation_id"`
	ActionHash       string `json:"action_hash"`
	PolicyVersion    string `json:"policy_version"`
	ExpectedRevision string `json:"expected_revision"`
}

type riskReadReceipt struct {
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

func validRiskDigest(value string) bool {
	if len(value) != 64 || value != strings.ToLower(value) {
		return false
	}
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == 32
}

func validRiskClientSPIFFE(identity, tenant string) bool {
	if !validSPIFFEID(identity) || !identityRE.MatchString(tenant) {
		return false
	}
	u, err := url.Parse(identity)
	if err != nil {
		return false
	}
	parts := strings.Split(u.Path, "/")
	return len(parts) == 5 && parts[2] == tenant && parts[4] == "guard-risk-reader"
}

// NewMTLSCurrentRiskReader creates a TLS 1.3 client that pins the explicit
// server CA pool, exact server SPIFFE identity and tenant-scoped client
// credential. Redirects and connection reuse are disabled so every authority
// observation performs a fresh peer-certificate validation.
func NewMTLSCurrentRiskReader(cfg RiskReaderConfig) (*MTLSCurrentRiskReader, error) {
	u, err := url.Parse(cfg.Origin)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" ||
		u.User != nil || u.Opaque != "" || u.Path != "" || u.RawPath != "" ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.String() != cfg.Origin ||
		!validSPIFFEID(cfg.ExpectedServerSPIFFE) ||
		!validRiskClientSPIFFE(cfg.ExpectedClientSPIFFE, cfg.TenantID) ||
		cfg.Roots == nil || len(cfg.Roots.Subjects()) == 0 ||
		len(cfg.Credential.Certificate) == 0 || cfg.Credential.PrivateKey == nil {
		return nil, ErrUnavailable
	}

	leaf, err := x509.ParseCertificate(cfg.Credential.Certificate[0])
	if err != nil || leaf == nil || leaf.IsCA || len(leaf.URIs) != 1 ||
		leaf.URIs[0] == nil || leaf.URIs[0].String() != cfg.ExpectedClientSPIFFE ||
		leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return nil, ErrUnavailable
	}
	now := time.Now()
	if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return nil, ErrUnavailable
	}
	clientAuth := false
	for _, usage := range leaf.ExtKeyUsage {
		if usage == x509.ExtKeyUsageClientAuth {
			clientAuth = true
			break
		}
	}
	if !clientAuth {
		return nil, ErrUnavailable
	}
	signer, ok := cfg.Credential.PrivateKey.(crypto.Signer)
	if !ok {
		return nil, ErrUnavailable
	}
	leafPublic, err := x509.MarshalPKIXPublicKey(leaf.PublicKey)
	if err != nil {
		return nil, ErrUnavailable
	}
	keyPublic, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil || !bytes.Equal(leafPublic, keyPublic) {
		return nil, ErrUnavailable
	}

	transport := &http.Transport{
		DisableKeepAlives:      true,
		TLSHandshakeTimeout:    3 * time.Second,
		ResponseHeaderTimeout:  5 * time.Second,
		MaxResponseHeaderBytes: maxRiskHeaderBytes,
		TLSClientConfig: &tls.Config{
			MinVersion:   tls.VersionTLS13,
			RootCAs:      cfg.Roots.Clone(),
			Certificates: []tls.Certificate{cfg.Credential},
			VerifyConnection: func(state tls.ConnectionState) error {
				if state.Version != tls.VersionTLS13 || len(state.VerifiedChains) == 0 ||
					len(state.PeerCertificates) == 0 {
					return ErrUnavailable
				}
				peer := state.PeerCertificates[0]
				now := time.Now()
				if peer == nil || peer.IsCA || len(peer.URIs) != 1 || peer.URIs[0] == nil ||
					peer.URIs[0].String() != cfg.ExpectedServerSPIFFE ||
					now.Before(peer.NotBefore) || !now.Before(peer.NotAfter) ||
					peer.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
					return ErrUnavailable
				}
				for _, usage := range peer.ExtKeyUsage {
					if usage == x509.ExtKeyUsageServerAuth {
						return nil
					}
				}
				return ErrUnavailable
			},
		},
	}
	return &MTLSCurrentRiskReader{
		origin: strings.TrimSuffix(u.String(), "/"),
		tenant: cfg.TenantID,
		client: &http.Client{
			Transport: transport,
			Timeout:   10 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

func (r *MTLSCurrentRiskReader) CloseIdleConnections() {
	if r != nil && r.client != nil {
		r.client.CloseIdleConnections()
	}
}

func (r *MTLSCurrentRiskReader) ReadCurrentRisk(
	ctx context.Context, binding ReviewBinding, expectedRevision string,
) (RiskEvidence, error) {
	var zero RiskEvidence
	if r == nil || r.client == nil || ctx == nil || ctx.Err() != nil {
		return zero, ErrUnavailable
	}
	if binding.TenantID != r.tenant ||
		!validEvidence(binding.TenantID) || !validEvidence(binding.OperationID) ||
		!validRiskDigest(binding.ActionHash) || !validEvidence(binding.PolicyVersion) ||
		!validEvidence(expectedRevision) {
		return zero, ErrDenied
	}
	payload := riskReadRequest{
		SchemaVersion:    riskReadRequestSchema,
		TenantID:         binding.TenantID,
		OperationID:      binding.OperationID,
		ActionHash:       binding.ActionHash,
		PolicyVersion:    binding.PolicyVersion,
		ExpectedRevision: expectedRevision,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return zero, ErrUnavailable
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, r.origin+riskReadPath, bytes.NewReader(raw))
	if err != nil {
		return zero, ErrUnavailable
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Accept-Encoding", "identity")
	request.Header.Set("Cache-Control", "no-store")
	request.Header.Set("Content-Type", "application/json")
	response, err := r.client.Do(request)
	if err != nil || ctx.Err() != nil {
		if response != nil && response.Body != nil {
			_ = response.Body.Close()
		}
		return zero, ErrUnavailable
	}
	defer response.Body.Close()
	switch response.StatusCode {
	case http.StatusOK:
	case http.StatusForbidden, http.StatusNotFound, http.StatusConflict:
		return zero, ErrDenied
	default:
		return zero, ErrUnavailable
	}
	body, err := readRiskReceipt(response)
	if err != nil {
		return zero, ErrUnavailable
	}
	receipt, err := decodeRiskReceipt(body)
	if err != nil || ctx.Err() != nil {
		return zero, ErrUnavailable
	}
	now := time.Now().UTC()
	if receipt.SchemaVersion != riskEvidenceSchema ||
		receipt.DecisionID == "" || !validEvidence(receipt.DecisionID) ||
		receipt.TenantID != binding.TenantID ||
		receipt.OperationID != binding.OperationID ||
		receipt.ActionHash != binding.ActionHash ||
		receipt.PolicyVersion != binding.PolicyVersion ||
		receipt.Revision != expectedRevision || !validEvidence(receipt.Revision) ||
		!validRiskDigest(receipt.PolicyDigest) || !validRiskDigest(receipt.EvidenceDigest) ||
		receipt.Status != RiskAllowed || receipt.Revoked || receipt.RevocationEpoch == 0 ||
		receipt.IssuedAt.IsZero() || receipt.IssuedAt.After(now) ||
		!receipt.ExpiresAt.After(now) || !receipt.ExpiresAt.After(receipt.IssuedAt) {
		return zero, ErrDenied
	}
	return RiskEvidence{
		Binding:         binding,
		DecisionID:      receipt.DecisionID,
		Revision:        receipt.Revision,
		PolicyDigest:    receipt.PolicyDigest,
		EvidenceDigest:  receipt.EvidenceDigest,
		RevocationEpoch: receipt.RevocationEpoch,
		Status:          receipt.Status,
		Revoked:         receipt.Revoked,
		IssuedAt:        receipt.IssuedAt.UTC(),
		ValidUntil:      receipt.ExpiresAt.UTC(),
	}, nil
}

func readRiskReceipt(response *http.Response) ([]byte, error) {
	if response == nil || response.Body == nil || response.Uncompressed ||
		len(response.Header.Values("Content-Encoding")) != 0 {
		return nil, ErrUnavailable
	}
	contentTypes := response.Header.Values("Content-Type")
	cacheControls := response.Header.Values("Cache-Control")
	if len(contentTypes) != 1 || len(cacheControls) != 1 || cacheControls[0] != "no-store" {
		return nil, ErrUnavailable
	}
	media, _, err := mime.ParseMediaType(contentTypes[0])
	if err != nil || media != "application/json" {
		return nil, ErrUnavailable
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxRiskReceiptBytes+1))
	if err != nil || len(raw) == 0 || len(raw) > maxRiskReceiptBytes || !utf8.Valid(raw) {
		return nil, ErrUnavailable
	}
	return bytes.TrimSpace(raw), nil
}

// decodeRiskReceipt rejects unknown, missing, duplicate and trailing JSON
// fields. The mTLS response is still untrusted protocol input.
func decodeRiskReceipt(raw []byte) (riskReadReceipt, error) {
	var receipt riskReadReceipt
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&receipt); err != nil {
		return riskReadReceipt{}, ErrUnavailable
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return riskReadReceipt{}, ErrUnavailable
	}
	canonical, err := json.Marshal(receipt)
	if err != nil || !bytes.Equal(canonical, raw) {
		return riskReadReceipt{}, ErrUnavailable
	}
	return receipt, nil
}
