package admission

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"net/http"
	"regexp"

	"github.com/avaargsh/EngageGuard/internal/approval"
)

const acpReviewerPath = "/internal/v1/guard-reviewer-permissions:verify"
const acpReviewerSchema = "acp.guard-reviewer-permission.v1"

var reviewDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)
var reviewOperation = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

type acpReviewerRequest struct {
	SchemaVersion string              `json:"schema_version"`
	ActorID       string              `json:"actor_id"`
	OperationID   string              `json:"operation_id"`
	ActionHash    string              `json:"action_hash"`
	Permission    approval.Permission `json:"permission"`
	Challenge     string              `json:"challenge"`
}

type acpReviewerReceipt struct {
	SchemaVersion string              `json:"schema_version"`
	TenantID      string              `json:"tenant_id"`
	ActorID       string              `json:"actor_id"`
	OperationID   string              `json:"operation_id"`
	ActionHash    string              `json:"action_hash"`
	Permission    approval.Permission `json:"permission"`
	Challenge     string              `json:"challenge"`
	Status        string              `json:"status"`
}

// ACPReviewerClient is a candidate for a separate reviewer authorization
// contract. It does not call capability verification and cannot issue
// approvals or permits. ACP must independently authorize the authenticated
// Guard peer, resolve the reviewer and check the operation-specific policy.
type ACPReviewerClient struct{ base *acpAuthorityHTTPClient }

var _ ReviewerPermissionSource = (*ACPReviewerClient)(nil)

func NewACPReviewerClient(origin, peer, tenant string, roots *x509.CertPool, credential tls.Certificate) (*ACPReviewerClient, error) {
	base, err := newACPPinnedHTTPClient(origin, peer, tenant, roots, credential)
	if err != nil {
		return nil, approval.ErrAuthority
	}
	return &ACPReviewerClient{base: base}, nil
}

func (c *ACPReviewerClient) CloseIdleConnections() {
	if c != nil && c.base != nil {
		c.base.closeIdleConnections()
	}
}

func (c *ACPReviewerClient) AuthorizeReviewer(ctx context.Context, p approval.Principal, operation, hash string, permission approval.Permission) error {
	if c == nil || c.base == nil || c.base.http == nil || ctx == nil || ctx.Err() != nil {
		return approval.ErrAuthority
	}
	if p.TenantID != c.base.tenant || !validIdentity(p.ActorID) || !reviewOperation.MatchString(operation) || !reviewDigest.MatchString(hash) {
		return approval.ErrForbidden
	}
	switch permission {
	case approval.QueryPermission, approval.DecidePermission, approval.RevokePermission:
	default:
		return approval.ErrForbidden
	}
	var challenge [16]byte
	if _, err := rand.Read(challenge[:]); err != nil {
		return approval.ErrAuthority
	}
	q := acpReviewerRequest{SchemaVersion: acpReviewerSchema, ActorID: p.ActorID, OperationID: operation,
		ActionHash: hash, Permission: permission, Challenge: hex.EncodeToString(challenge[:])}
	res, err := c.base.postJSON(ctx, acpReviewerPath, q)
	if err != nil {
		return approval.ErrAuthority
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusForbidden {
		return approval.ErrForbidden
	}
	if res.StatusCode != http.StatusOK {
		return approval.ErrAuthority
	}
	raw, err := readACPReceipt(res)
	if err != nil {
		return approval.ErrAuthority
	}
	var got acpReviewerReceipt
	if err := decodeCanonicalACPReceipt(raw, &got); err != nil || ctx.Err() != nil ||
		got.SchemaVersion != q.SchemaVersion || got.TenantID != p.TenantID || got.ActorID != q.ActorID ||
		got.OperationID != q.OperationID || got.ActionHash != q.ActionHash || got.Permission != q.Permission ||
		got.Challenge != q.Challenge || got.Status != "VERIFIED" {
		return approval.ErrAuthority
	}
	return nil
}
