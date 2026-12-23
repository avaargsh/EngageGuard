package admission

import (
	"bytes"
	"context"
	"time"

	"github.com/avaargsh/EngageGuard/internal/action"
	"github.com/avaargsh/EngageGuard/internal/issuer"
)

// LocalMetricsPin is supplied by the trusted local operator, not a caller or
// the accepted submission. The normative ActionHash binds all subject,
// resource, release, tool, policy, audience and immutable intent selectors.
// The separate approval and risk references still require live verification.
type LocalMetricsPin struct {
	Tenant       string    `json:"tenant"`
	Operation    string    `json:"operation_id"`
	ActionHash   string    `json:"action_hash"`
	ApprovalRef  string    `json:"approval_ref"`
	RiskRevision string    `json:"risk_revision"`
	ValidUntil   time.Time `json:"valid_until"`
}

func (p LocalMetricsPin) valid(now time.Time) bool {
	_, offset := p.ValidUntil.Zone()
	return offset == 0 && validIdentity(p.Tenant) && boundReceiptOperationPattern.MatchString(p.Operation) &&
		reviewerEvidenceSHA256.MatchString(p.ActionHash) && validIdentity(p.ApprovalRef) && validIdentity(p.RiskRevision) &&
		p.ValidUntil.Equal(p.ValidUntil.Truncate(time.Microsecond)) &&
		p.ValidUntil.After(now) && !p.ValidUntil.After(now.Add(3*time.Minute))
}

func (p LocalMetricsPin) matches(resolved action.ActionRequest) bool {
	hash, err := action.ActionHash(resolved)
	return err == nil && resolved.TenantID == p.Tenant && resolved.OperationID == p.Operation && hash == p.ActionHash &&
		resolved.Capability.ID == "sre.metrics.read" && resolved.Capability.Version == "1.0.0" &&
		resolved.ResourceRef == "payments" && bytes.Equal(resolved.Arguments, []byte("{}"))
}

type localMetricsIssueSource struct {
	source *originalIdentityReviewActionSource
	pin    LocalMetricsPin
}

func (f *LocalReferenceFrontend) metricsSource(pin LocalMetricsPin) (*localMetricsIssueSource, error) {
	if f == nil || f.source == nil || f.tenant != pin.Tenant || !pin.valid(time.Now()) {
		return nil, ErrLocalReferenceConfiguration
	}
	return &localMetricsIssueSource{source: f.source, pin: pin}, nil
}

func (s *localMetricsIssueSource) resolve(ctx context.Context) (action.ActionRequest, error) {
	var zero action.ActionRequest
	if s == nil || s.source == nil || ctx == nil || ctx.Err() != nil || !s.pin.valid(time.Now()) {
		return zero, issuer.ErrDenied
	}
	accepted, err := s.source.ReadAcceptedSubmission(ctx, s.pin.Tenant, s.pin.Operation)
	if err != nil {
		return zero, err
	}
	resolved, err := s.source.ResolveReviewAction(ctx, accepted)
	if err != nil {
		return zero, err
	}
	if !s.pin.matches(resolved) || ctx.Err() != nil {
		return zero, issuer.ErrDenied
	}
	return resolved, nil
}

// VerifyIssue re-derives the accepted original action and the live Runtime
// attempt/turn. It does not mint permission. ReviewBoundAuthority separately
// checks current approvals and independently signed Risk Authority evidence.
func (s *localMetricsIssueSource) VerifyIssue(ctx context.Context, input action.ActionRequest) (issuer.Authorization, error) {
	var zero issuer.Authorization
	if s == nil || s.source == nil || ctx == nil || ctx.Err() != nil || !s.pin.valid(time.Now()) || !s.pin.matches(input) {
		return zero, issuer.ErrDenied
	}
	accepted, err := s.source.ReadAcceptedSubmission(ctx, s.pin.Tenant, s.pin.Operation)
	if err != nil {
		return zero, err
	}
	resolved, err := s.source.ResolveReviewAction(ctx, accepted)
	if err != nil {
		return zero, err
	}
	if !s.pin.matches(resolved) {
		return zero, issuer.ErrDenied
	}
	_, principal, err := s.source.readBound(ctx, accepted)
	if err != nil {
		return zero, err
	}
	submission, err := action.ParseActionSubmission(accepted.Raw)
	if err != nil {
		return zero, issuer.ErrDenied
	}
	observed, err := s.source.verifier.verifySubmission(ctx, principal, submission, true)
	if err != nil {
		return zero, err
	}
	if observed.Capability.ContractSHA256 != resolved.Capability.ContractSHA256 ||
		observed.Capability.SubjectID != resolved.SubjectID || observed.Capability.ToolBindingDigest != resolved.ToolBindingDigest ||
		observed.Capability.PolicyRevision != resolved.PolicyVersion || observed.Capability.Audience != resolved.Audience ||
		ctx.Err() != nil || !s.pin.valid(time.Now()) {
		return zero, issuer.ErrDenied
	}
	return issuer.Authorization{TenantID: resolved.TenantID, RunID: resolved.RunID,
		RuntimeAttemptID: observed.Execution.RunAttemptID, TurnID: observed.Execution.TurnID,
		ApprovalRef: s.pin.ApprovalRef, RiskRevision: s.pin.RiskRevision, DecisionID: resolved.DecisionID,
		PlanID: resolved.PlanID, PlanHash: resolved.PlanHash, StepID: resolved.StepID, CapabilityID: resolved.Capability.ID,
		CapabilityVersion: resolved.Capability.Version, CapabilityContractSHA256: resolved.Capability.ContractSHA256,
		ActionHash: s.pin.ActionHash, ToolBindingDigest: resolved.ToolBindingDigest, PolicyVersion: resolved.PolicyVersion,
		Audience: resolved.Audience, ValidUntil: s.pin.ValidUntil}, nil
}

var _ issuer.Authority = (*localMetricsIssueSource)(nil)
