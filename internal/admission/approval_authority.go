package admission

import (
	"context"
	"errors"
	"fmt"

	"github.com/avaargsh/EngageGuard/internal/acceptance/postgres"
	"github.com/avaargsh/EngageGuard/internal/action"
	"github.com/avaargsh/EngageGuard/internal/approval"
)

// AcceptedReviewSource is implemented by the existing durable admission
// Store. Its bytes are original intent, not resolved authorization.
type AcceptedReviewSource interface {
	ReadAcceptedSubmission(context.Context, string, string) (postgres.AcceptedSubmission, error)
}

// ReviewActionSource must independently resolve current identity, Run, Plan,
// capability, tool binding, policy and audience from their owning authorities.
// It must not manufacture missing fields from an approval or a Permit.
type ReviewActionSource interface {
	ResolveReviewAction(context.Context, postgres.AcceptedSubmission) (action.ActionRequest, error)
}

// ReviewerPermissionSource must check current reviewer permission for this
// exact action digest and operation. Agent capability access is not enough.
type ReviewerPermissionSource interface {
	AuthorizeReviewer(context.Context, approval.Principal, string, string, approval.Permission) error
}

type ComposedReviewAuthority struct {
	accepted AcceptedReviewSource
	resolved ReviewActionSource
	access   ReviewerPermissionSource
}

var _ approval.ReviewAuthority = (*ComposedReviewAuthority)(nil)
var _ AcceptedReviewSource = (*postgres.Store)(nil)

func NewComposedReviewAuthority(accepted AcceptedReviewSource, resolved ReviewActionSource, access ReviewerPermissionSource) (*ComposedReviewAuthority, error) {
	if nilAuthority(accepted) || nilAuthority(resolved) || nilAuthority(access) {
		return nil, approval.ErrAuthority
	}
	return &ComposedReviewAuthority{accepted: accepted, resolved: resolved, access: access}, nil
}

func (a *ComposedReviewAuthority) ResolveForReview(ctx context.Context, p approval.Principal, operation string, permission approval.Permission) (action.ActionRequest, error) {
	var zero action.ActionRequest
	if a == nil || ctx == nil || nilAuthority(a.accepted) || nilAuthority(a.resolved) || nilAuthority(a.access) || ctx.Err() != nil {
		return zero, approval.ErrAuthority
	}
	if !validIdentity(p.TenantID) || !validIdentity(p.ActorID) || !validIdentity(operation) {
		return zero, approval.ErrForbidden
	}
	switch permission {
	case approval.QueryPermission, approval.DecidePermission, approval.RevokePermission:
	default:
		return zero, approval.ErrForbidden
	}
	source, err := a.accepted.ReadAcceptedSubmission(ctx, p.TenantID, operation)
	if err != nil {
		if errors.Is(err, postgres.ErrSnapshotMissing) {
			return zero, approval.ErrForbidden
		}
		return zero, approval.ErrAuthority
	}
	digest, err := action.SubmissionDigest(source.Raw)
	if err != nil || source.Operation.TenantID != p.TenantID || source.Operation.OperationID != operation ||
		source.Operation.Status != "ACCEPTED" || source.Operation.SubmissionDigest != digest {
		return zero, approval.ErrAuthority
	}
	submission, err := action.ParseActionSubmission(source.Raw)
	if err != nil {
		return zero, approval.ErrAuthority
	}
	resolve := func() (action.ActionRequest, string, error) {
		// Pass a fresh copy: a mutable source implementation cannot change
		// the original accepted bytes across authority reads.
		copySource := source
		copySource.Raw = append([]byte(nil), source.Raw...)
		resolved, err := a.resolved.ResolveReviewAction(ctx, copySource)
		if err != nil {
			if errors.Is(err, approval.ErrForbidden) || errors.Is(err, ErrForbidden) {
				return zero, "", approval.ErrForbidden
			}
			return zero, "", approval.ErrAuthority
		}
		if resolved.TenantID != p.TenantID || resolved.OperationID != operation ||
			resolved.RunID != submission.RunID || resolved.DecisionID != submission.DecisionID ||
			resolved.PlanID != submission.PlanID || resolved.PlanHash != submission.PlanHash ||
			resolved.StepID != submission.StepID || resolved.Capability.ID != submission.Capability.ID ||
			resolved.Capability.Version != submission.Capability.Version || resolved.ResourceRef != submission.ResourceRef {
			return zero, "", approval.ErrAuthority
		}
		hash, err := action.ActionHash(resolved)
		if err != nil {
			return zero, "", approval.ErrAuthority
		}
		// Reuse the normative ActionHash implementation to compare canonical
		// arguments without changing their semantics or using a second hash.
		expected := resolved
		expected.Arguments = submission.Arguments
		if !action.ApprovalMatchesActionHash(hash, expected) {
			return zero, "", approval.ErrAuthority
		}
		return resolved, hash, nil
	}
	_, hash, err := resolve()
	if err != nil {
		return zero, err
	}
	if err := a.access.AuthorizeReviewer(ctx, p, operation, hash, permission); err != nil {
		if errors.Is(err, approval.ErrForbidden) || errors.Is(err, ErrForbidden) {
			return zero, approval.ErrForbidden
		}
		return zero, approval.ErrAuthority
	}
	resolved, postHash, err := resolve()
	if err != nil {
		return zero, err
	}
	if postHash != hash || ctx.Err() != nil {
		return zero, fmt.Errorf("%w: action changed during reviewer authorization", approval.ErrAuthority)
	}
	// This narrows a distributed race, not an execution fence. The issuer
	// and executor must still verify current approval and risk independently.
	return resolved, nil
}
