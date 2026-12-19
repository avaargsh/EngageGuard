package admission

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"net/http"
	"net/url"
	"time"

	"github.com/avaargsh/EngageGuard/internal/executorpep"
)

const (
	executorCredentialSchema = "platform.executor-credential.v1"
	executorCredentialPath   = "/internal/v1/executor-credentials:inspect"
)

// ExecutorCredentialClient reads an independently owned registry over pinned
// mTLS. It never provisions credentials, changes registry state or grants effects.
type ExecutorCredentialClient struct {
	base *acpAuthorityHTTPClient
}

func NewExecutorCredentialClient(origin, expectedSPIFFE, tenant string, roots *x509.CertPool, credential tls.Certificate) (*ExecutorCredentialClient, error) {
	base, err := newACPPinnedHTTPClient(origin, expectedSPIFFE, tenant, roots, credential)
	if err != nil {
		return nil, executorpep.ErrUnavailable
	}
	return &ExecutorCredentialClient{base: base}, nil
}

func (c *ExecutorCredentialClient) CloseIdleConnections() {
	if c != nil {
		c.base.closeIdleConnections()
	}
}

type executorCredentialRequest struct {
	SchemaVersion     string `json:"schema_version"`
	Challenge         string `json:"challenge"`
	TenantID          string `json:"tenant_id"`
	Audience          string `json:"audience"`
	ToolBindingDigest string `json:"tool_binding_digest"`
	ExecutorSPIFFEID  string `json:"executor_spiffe_id"`
	LeafSHA256        string `json:"leaf_sha256"`
	TrustRootSHA256   string `json:"trust_root_sha256"`
}

type executorCredentialReceipt struct {
	executorCredentialRequest
	Status     string    `json:"status"`
	Revision   int64     `json:"revision"`
	ValidUntil time.Time `json:"valid_until"`
}

func (c *ExecutorCredentialClient) ReadCurrentCredential(ctx context.Context, scope executorpep.CredentialScope) (executorpep.CredentialObservation, error) {
	var zero executorpep.CredentialObservation
	if c == nil || c.base == nil || c.base.http == nil || ctx == nil || ctx.Err() != nil {
		return zero, executorpep.ErrUnavailable
	}
	identity, err := url.Parse(scope.Credential.SPIFFEID)
	if err != nil || identity == nil || identity.Host == "" || identity.Host != identity.Hostname() {
		return zero, executorpep.ErrLiveDenied
	}
	if _, err := validateRuntimeSPIFFE(scope.Credential.SPIFFEID, identity.Host); err != nil ||
		scope.TenantID != c.base.tenant || !validIdentity(scope.TenantID) ||
		!validACPAuthorityIdentifier(scope.Audience) || !canonicalSHA256(scope.ToolBindingDigest) ||
		scope.Credential.LeafSHA256 == ([32]byte{}) || scope.Credential.TrustRootSHA256 == ([32]byte{}) {
		return zero, executorpep.ErrLiveDenied
	}
	var challenge [32]byte
	if _, err := rand.Read(challenge[:]); err != nil {
		return zero, executorpep.ErrUnavailable
	}
	payload := executorCredentialRequest{
		SchemaVersion: executorCredentialSchema,
		Challenge:     hex.EncodeToString(challenge[:]),
		TenantID:      scope.TenantID, Audience: scope.Audience, ToolBindingDigest: scope.ToolBindingDigest,
		ExecutorSPIFFEID: scope.Credential.SPIFFEID,
		LeafSHA256:       hex.EncodeToString(scope.Credential.LeafSHA256[:]),
		TrustRootSHA256:  hex.EncodeToString(scope.Credential.TrustRootSHA256[:]),
	}
	response, err := c.base.postJSON(ctx, executorCredentialPath, payload)
	if err != nil {
		return zero, executorpep.ErrUnavailable
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusForbidden {
		return zero, executorpep.ErrLiveDenied
	}
	if response.StatusCode != http.StatusOK {
		return zero, executorpep.ErrUnavailable
	}
	raw, err := readACPReceipt(response)
	if err != nil {
		return zero, executorpep.ErrUnavailable
	}
	var receipt executorCredentialReceipt
	if decodeCanonicalACPReceipt(raw, &receipt) != nil || receipt.executorCredentialRequest != payload ||
		ctx.Err() != nil {
		return zero, executorpep.ErrUnavailable
	}
	if receipt.Status != "ACTIVE" {
		return zero, executorpep.ErrLiveDenied
	}
	observation := executorpep.CredentialObservation{
		Scope: scope, Revision: receipt.Revision, ValidUntil: receipt.ValidUntil,
	}
	if !observation.Current(scope, time.Now()) {
		return zero, executorpep.ErrUnavailable
	}
	return observation, nil
}

var _ executorpep.CredentialAuthority = (*ExecutorCredentialClient)(nil)
