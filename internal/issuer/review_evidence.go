package issuer

import (
	"time"

	"github.com/avaargsh/EngageGuard/internal/action"
)

// ReviewBinding identifies the exact Guard-resolved intent that was reviewed.
// The ActionHash also binds the Run, actor, capability, arguments and audience.
type ReviewBinding struct {
	TenantID      string
	OperationID   string
	ActionHash    string
	PolicyVersion string
}

const (
	ApprovalApproved = "APPROVED"
	RiskAllowed      = "ALLOW"
)

// ApprovalEvidence and RiskEvidence are internal source records. They must be
// obtained from independently authenticated, current authorities, never
// decoded from an untrusted ActionSubmission.
type ApprovalEvidence struct {
	Binding    ReviewBinding
	Reference  string
	Status     string
	Revoked    bool
	ValidUntil time.Time
}

// RiskEvidence is a source-authenticated immutable risk decision observation.
// The revision identifies the source record; policy/evidence digests and the
// revocation epoch make the decision's provenance and current validity
// independently auditable by the issuer.
type RiskEvidence struct {
	Binding         ReviewBinding
	DecisionID      string
	Revision        string
	PolicyDigest    string
	EvidenceDigest  string
	RevocationEpoch uint64
	Status          string
	Revoked         bool
	IssuedAt        time.Time
	ValidUntil      time.Time
}

// reviewSummary is not an authorization or Permit. It carries only the
// review evidence references and their common validity ceiling.
type reviewSummary struct {
	ApprovalRef  string
	RiskRevision string
	ValidUntil   time.Time
}

// validateReviewEvidence checks consistency and validity of the observations.
// Source authenticity and freshness are established by the independently
// authenticated readers; this function is not an execution permission.
func validateReviewEvidence(resolved action.ActionRequest, approval ApprovalEvidence, risk RiskEvidence, now time.Time) (reviewSummary, error) {
	hash, err := action.ActionHash(resolved)
	if err != nil || now.IsZero() {
		return reviewSummary{}, ErrDenied
	}
	expected := ReviewBinding{
		TenantID: resolved.TenantID, OperationID: resolved.OperationID,
		ActionHash: hash, PolicyVersion: resolved.PolicyVersion,
	}
	if approval.Binding != expected || risk.Binding != expected ||
		approval.Status != ApprovalApproved || risk.Status != RiskAllowed ||
		approval.Revoked || risk.Revoked ||
		!validEvidence(approval.Reference) || !validEvidence(risk.DecisionID) ||
		!validEvidence(risk.Revision) || !validRiskDigest(risk.PolicyDigest) ||
		!validRiskDigest(risk.EvidenceDigest) || risk.RevocationEpoch == 0 ||
		risk.IssuedAt.IsZero() || risk.IssuedAt.After(now) ||
		!approval.ValidUntil.After(now) || !risk.ValidUntil.After(now) ||
		!risk.ValidUntil.After(risk.IssuedAt) {
		return reviewSummary{}, ErrDenied
	}
	until := approval.ValidUntil
	if risk.ValidUntil.Before(until) {
		until = risk.ValidUntil
	}
	return reviewSummary{
		ApprovalRef:  approval.Reference,
		RiskRevision: risk.Revision,
		ValidUntil:   until,
	}, nil
}
