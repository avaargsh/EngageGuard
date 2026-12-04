package issuer

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/avaargsh/EngageGuard/internal/approval"
)

type approvalReviewReaderFunc func(context.Context, approval.Binding, string) (approval.Record, error)

func (f approvalReviewReaderFunc) GetEffectiveApproved(ctx context.Context, b approval.Binding, id string) (approval.Record, error) {
	return f(ctx, b, id)
}

type riskReviewReaderFunc func(context.Context, ReviewBinding, string) (RiskEvidence, error)

func (f riskReviewReaderFunc) ReadCurrentRisk(ctx context.Context, b ReviewBinding, revision string) (RiskEvidence, error) {
	return f(ctx, b, revision)
}

func TestReviewBoundAuthorityRequiresIndependentCurrentEvidence(t *testing.T) {
	now := time.Date(2026, 12, 4, 3, 0, 0, 0, time.UTC)
	resolved := resolvedActionRequest()
	base := authorizationForAction(t, resolved, now)
	b := approval.Binding{
		TenantID: resolved.TenantID, OperationID: resolved.OperationID,
		ActionHash: base.ActionHash, PolicyVersion: resolved.PolicyVersion,
	}
	pending, err := approval.New(base.ApprovalRef, b, "requester", now.Add(-time.Minute), now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	approved, err := approval.Decide(pending, approval.Decision{
		ID: "decision", ApprovalID: pending.ID, Binding: b,
		Reviewer: "reviewer", Outcome: approval.Approved,
	}, now.Add(-time.Second))
	if err != nil {
		t.Fatal(err)
	}
	risk := RiskEvidence{
		Binding: ReviewBinding(b), Revision: base.RiskRevision, Status: RiskAllowed,
		ValidUntil: now.Add(30 * time.Second),
	}

	for _, scenario := range []string{"valid", "missing_risk", "risk_denied", "risk_binding_drift", "risk_revision_drift", "risk_postflight_drift", "risk_unavailable", "approval_revoked", "approval_postflight_revoked", "canceled"} {
		t.Run(scenario, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			approvalReads, riskReads := 0, 0
			ar := approvalReviewReaderFunc(func(_ context.Context, binding approval.Binding, id string) (approval.Record, error) {
				approvalReads++
				if binding != b || id != approved.ID {
					t.Fatal("incorrect approval selector")
				}
				if scenario == "approval_revoked" || (scenario == "approval_postflight_revoked" && approvalReads == 2) {
					return approval.Record{}, approval.ErrInactive
				}
				return approved, nil
			})
			rr := riskReviewReaderFunc(func(_ context.Context, binding ReviewBinding, revision string) (RiskEvidence, error) {
				riskReads++
				if binding != risk.Binding || revision != risk.Revision {
					t.Fatal("incorrect risk selector")
				}
				current := risk
				switch scenario {
				case "risk_denied":
					current.Status = "DENY"
				case "risk_binding_drift":
					current.Binding.PolicyVersion = "different-policy"
				case "risk_revision_drift":
					current.Revision = "different-risk"
				case "risk_postflight_drift":
					if riskReads == 2 {
						current.ValidUntil = current.ValidUntil.Add(-time.Second)
					}
				case "risk_unavailable":
					return RiskEvidence{}, errors.New("risk source unavailable")
				case "canceled":
					cancel()
				}
				return current, nil
			})
			if scenario == "missing_risk" {
				rr = nil
			}
			authority, err := NewReviewBoundAuthority(&actionRequestAuthority{result: base}, ar, rr, func() time.Time { return now })
			if scenario == "missing_risk" {
				if !errors.Is(err, ErrUnavailable) || authority != nil {
					t.Fatalf("missing risk source accepted: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			ledger := &actionRequestLedger{}
			service, err := New(Config{
				IssuerIdentity: "spiffe://platform.example/ns/guard/sa/issuer",
				MaxTTL:         5 * time.Minute,
				Now:            func() time.Time { return now },
			}, authority, ledger)
			if err != nil {
				t.Fatal(err)
			}
			p, err := service.Issue(ctx, resolved)
			if scenario == "valid" {
				if err != nil || ledger.calls != 1 || approvalReads != 2 || riskReads != 2 {
					t.Fatalf("valid review did not reach ledger once: %v", err)
				}
				v := p.Draft.Values()
				if v.ApprovalRef != approved.ID || v.RiskRevision != risk.Revision ||
					!v.ExpiresAt.Equal(risk.ValidUntil) || v.RuntimeAttemptID != base.RuntimeAttemptID || v.TurnID != base.TurnID {
					t.Fatalf("review lost authority or expiry binding: %+v", v)
				}
				return
			}
			want := ErrDenied
			if scenario == "risk_unavailable" || scenario == "canceled" {
				want = ErrUnavailable
			}
			if !errors.Is(err, want) || p != (ScopedPermit{}) || ledger.calls != 0 {
				t.Fatalf("unsafe review reached ledger: scenario=%s result=%+v err=%v calls=%d", scenario, p, err, ledger.calls)
			}
		})
	}
}
