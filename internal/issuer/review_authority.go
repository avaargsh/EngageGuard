package issuer

import (
	"bytes"
	"context"
	"errors"
	"time"

	"github.com/avaargsh/EngageGuard/internal/action"
	"github.com/avaargsh/EngageGuard/internal/approval"
)

// EffectiveApprovalReader must read current Guard-owned durable approval state.
// A historical receipt or request-supplied approval is not a valid source.
type EffectiveApprovalReader interface {
	GetEffectiveApproved(context.Context, approval.Binding, string) (approval.Record, error)
}

// CurrentRiskReader must independently authenticate the owning risk authority
// and read its current decision, not echo a previously supplied revision.
type CurrentRiskReader interface {
	ReadCurrentRisk(context.Context, ReviewBinding, string) (RiskEvidence, error)
}

// ReviewBoundAuthority adds independent approval and risk observations to a
// trusted Run/Decision/capability authority. This internal adapter is not
// deployed automatically and does not make distributed reads atomic with a
// later Permit persistence or external effect.
type ReviewBoundAuthority struct {
	base      Authority
	approvals EffectiveApprovalReader
	risk      CurrentRiskReader
	now       func() time.Time
}

var _ Authority = (*ReviewBoundAuthority)(nil)
var _ EffectiveApprovalReader = (*approval.Postgres)(nil)

func NewReviewBoundAuthority(base Authority, approvals EffectiveApprovalReader, risk CurrentRiskReader, now func() time.Time) (*ReviewBoundAuthority, error) {
	if missing(base) || missing(approvals) || missing(risk) || now == nil {
		return nil, ErrUnavailable
	}
	return &ReviewBoundAuthority{base: base, approvals: approvals, risk: risk, now: now}, nil
}

func (a *ReviewBoundAuthority) VerifyIssue(ctx context.Context, resolved action.ActionRequest) (Authorization, error) {
	var zero Authorization
	if a == nil || ctx == nil || missing(a.base) || missing(a.approvals) || missing(a.risk) || a.now == nil || ctx.Err() != nil {
		return zero, ErrUnavailable
	}
	resolved.Arguments = bytes.Clone(resolved.Arguments)
	hash, err := action.ActionHash(resolved)
	if err != nil {
		return zero, ErrDenied
	}
	binding := ReviewBinding{
		TenantID: resolved.TenantID, OperationID: resolved.OperationID,
		ActionHash: hash, PolicyVersion: resolved.PolicyVersion,
	}
	readBase := func() (Authorization, error) {
		if ctx.Err() != nil {
			return zero, ErrUnavailable
		}
		baseInput := resolved
		baseInput.Arguments = bytes.Clone(resolved.Arguments)
		return a.base.VerifyIssue(ctx, baseInput)
	}
	auth, err := readBase()
	if err != nil {
		return zero, err
	}
	if ctx.Err() != nil {
		return zero, ErrUnavailable
	}
	if auth.TenantID != binding.TenantID || auth.ActionHash != hash || auth.PolicyVersion != binding.PolicyVersion ||
		!validEvidence(auth.ApprovalRef) || !validEvidence(auth.RiskRevision) {
		return zero, ErrDenied
	}

	read := func() (approval.Record, RiskEvidence, reviewSummary, time.Time, error) {
		if ctx.Err() != nil {
			return approval.Record{}, RiskEvidence{}, reviewSummary{}, time.Time{}, ErrUnavailable
		}
		risk, err := a.risk.ReadCurrentRisk(ctx, binding, auth.RiskRevision)
		if err != nil {
			if errors.Is(err, ErrDenied) {
				return approval.Record{}, RiskEvidence{}, reviewSummary{}, time.Time{}, ErrDenied
			}
			return approval.Record{}, RiskEvidence{}, reviewSummary{}, time.Time{}, ErrUnavailable
		}
		if ctx.Err() != nil {
			return approval.Record{}, RiskEvidence{}, reviewSummary{}, time.Time{}, ErrUnavailable
		}
		record, err := a.approvals.GetEffectiveApproved(ctx, approval.Binding(binding), auth.ApprovalRef)
		if err != nil {
			if errors.Is(err, approval.ErrInactive) || errors.Is(err, approval.ErrNotFound) || errors.Is(err, approval.ErrInvalid) {
				return approval.Record{}, RiskEvidence{}, reviewSummary{}, time.Time{}, ErrDenied
			}
			return approval.Record{}, RiskEvidence{}, reviewSummary{}, time.Time{}, ErrUnavailable
		}
		if ctx.Err() != nil {
			return approval.Record{}, RiskEvidence{}, reviewSummary{}, time.Time{}, ErrUnavailable
		}
		now := a.now().UTC()
		if now.IsZero() || !auth.ValidUntil.After(now) || record.ID != auth.ApprovalRef ||
			risk.Revision != auth.RiskRevision || !record.EffectiveApproved(now) {
			return approval.Record{}, RiskEvidence{}, reviewSummary{}, time.Time{}, ErrDenied
		}
		risk.ValidUntil = risk.ValidUntil.UTC()
		summary, err := validateReviewEvidence(resolved, ApprovalEvidence{
			Binding: ReviewBinding(record.Binding), Reference: record.ID, Status: string(record.Status),
			Revoked: !record.RevokedAt.IsZero(), ValidUntil: record.ExpiresAt,
		}, risk, now)
		return record, risk, summary, now, err
	}
	firstApproval, firstRisk, _, firstNow, err := read()
	if err != nil {
		return zero, err
	}
	// Re-read the underlying Run/Decision/capability authority between review
	// observations. A changed Attempt, Turn, policy, or evidence selector
	// must not be hidden by stable approval and risk receipts.
	postflight, err := readBase()
	if ctx.Err() != nil {
		return zero, ErrUnavailable
	}
	if err != nil {
		return zero, err
	}
	// A refreshed source can shorten the deadline but cannot extend the
	// original authority window. Compare all non-time fields exactly.
	firstIdentity, currentIdentity := auth, postflight
	firstIdentity.ValidUntil, currentIdentity.ValidUntil = time.Time{}, time.Time{}
	if firstIdentity != currentIdentity || !postflight.ValidUntil.After(firstNow) {
		return zero, ErrDenied
	}
	if postflight.ValidUntil.Before(auth.ValidUntil) {
		auth.ValidUntil = postflight.ValidUntil
	}
	currentApproval, currentRisk, summary, now, err := read()
	if err != nil {
		return zero, err
	}
	if now.Before(firstNow) || ctx.Err() != nil {
		return zero, ErrUnavailable
	}
	if firstApproval != currentApproval || firstRisk != currentRisk {
		return zero, ErrDenied
	}
	if summary.ValidUntil.Before(auth.ValidUntil) {
		auth.ValidUntil = summary.ValidUntil
	}
	return auth, nil
}
