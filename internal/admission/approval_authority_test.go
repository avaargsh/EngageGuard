package admission

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/avaargsh/EngageGuard/internal/acceptance/postgres"
	"github.com/avaargsh/EngageGuard/internal/action"
	"github.com/avaargsh/EngageGuard/internal/approval"
)

type reviewAcceptedStub struct {
	value postgres.AcceptedSubmission
	err   error
}

func (s *reviewAcceptedStub) ReadAcceptedSubmission(context.Context, string, string) (postgres.AcceptedSubmission, error) {
	return s.value, s.err
}

type reviewResolvedStub struct {
	value action.ActionRequest
	err   error
	drift bool
	calls int
}

func (s *reviewResolvedStub) ResolveReviewAction(context.Context, postgres.AcceptedSubmission) (action.ActionRequest, error) {
	s.calls++
	value := s.value
	if s.drift && s.calls > 1 {
		value.PolicyVersion = "changed"
	}
	return value, s.err
}

type reviewPermissionStub struct {
	err        error
	p          approval.Principal
	op, hash   string
	permission approval.Permission
	calls      int
}

func (s *reviewPermissionStub) AuthorizeReviewer(_ context.Context, p approval.Principal, op, hash string, permission approval.Permission) error {
	s.calls++
	s.p, s.op, s.hash, s.permission = p, op, hash, permission
	return s.err
}

func TestComposedReviewAuthorityExactAcceptedSource(t *testing.T) {
	ctx := context.Background()
	principal := approval.Principal{TenantID: "tenant", ActorID: "reviewer"}
	submission := action.ActionSubmission{
		SchemaVersion: "action-submission.v1",
		RunID:         "run", DecisionID: "decision", PlanID: "plan", PlanHash: strings.Repeat("a", 64),
		StepID: "step", Capability: action.ActionCapabilitySelector{ID: "sre.metrics.read", Version: "1.0.0"},
		ResourceRef: "resource", Arguments: json.RawMessage(`{"name":"metric"}`),
	}
	raw, err := json.Marshal(submission)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := action.SubmissionDigest(raw)
	if err != nil {
		t.Fatal(err)
	}
	source := postgres.AcceptedSubmission{Operation: postgres.Operation{TenantID: "tenant", OperationID: "op", Status: "ACCEPTED", SubmissionDigest: digest}, Raw: raw}
	resolved := action.ActionRequest{
		SchemaVersion: "action-request.v1",
		TenantID:      "tenant", SubjectID: "subject", ActorID: "requester", WorkloadID: "runtime", AgentID: "agent",
		RunID: submission.RunID, DecisionID: submission.DecisionID, PlanID: submission.PlanID, PlanHash: submission.PlanHash,
		StepID: submission.StepID, OperationID: "op",
		Capability:  action.ActionCapabilityRef{ID: submission.Capability.ID, Version: submission.Capability.Version, ContractSHA256: strings.Repeat("b", 64)},
		ResourceRef: submission.ResourceRef, Arguments: json.RawMessage(`{ "name": "metric" }`),
		ToolBindingDigest: strings.Repeat("c", 64), PolicyVersion: "policy", Audience: "executor",
	}
	for _, tc := range []struct {
		name   string
		change func(*reviewAcceptedStub, *reviewResolvedStub, *reviewPermissionStub)
		want   error
		calls  int
	}{
		{"exact source", func(*reviewAcceptedStub, *reviewResolvedStub, *reviewPermissionStub) {}, nil, 1},
		{"missing accepted source", func(s *reviewAcceptedStub, _ *reviewResolvedStub, _ *reviewPermissionStub) {
			s.err = postgres.ErrSnapshotMissing
		}, approval.ErrForbidden, 0},
		{"corrupt digest", func(s *reviewAcceptedStub, _ *reviewResolvedStub, _ *reviewPermissionStub) {
			s.value.Operation.SubmissionDigest = strings.Repeat("0", 64)
		}, approval.ErrAuthority, 0},
		{"wrong source tenant", func(s *reviewAcceptedStub, _ *reviewResolvedStub, _ *reviewPermissionStub) {
			s.value.Operation.TenantID = "other"
		}, approval.ErrAuthority, 0},
		{"unaccepted source", func(s *reviewAcceptedStub, _ *reviewResolvedStub, _ *reviewPermissionStub) {
			s.value.Operation.Status = "PENDING"
		}, approval.ErrAuthority, 0},
		{"resolved wrong operation", func(_ *reviewAcceptedStub, r *reviewResolvedStub, _ *reviewPermissionStub) {
			r.value.OperationID = "other"
		}, approval.ErrAuthority, 0},
		{"resolved wrong plan", func(_ *reviewAcceptedStub, r *reviewResolvedStub, _ *reviewPermissionStub) { r.value.PlanID = "other" }, approval.ErrAuthority, 0},
		{"resolved changed arguments", func(_ *reviewAcceptedStub, r *reviewResolvedStub, _ *reviewPermissionStub) {
			r.value.Arguments = json.RawMessage(`{"name":"other"}`)
		}, approval.ErrAuthority, 0},
		{"permission denied", func(_ *reviewAcceptedStub, _ *reviewResolvedStub, p *reviewPermissionStub) {
			p.err = approval.ErrForbidden
		}, approval.ErrForbidden, 1},
		{"permission source outage", func(_ *reviewAcceptedStub, _ *reviewResolvedStub, p *reviewPermissionStub) {
			p.err = errors.New("offline")
		}, approval.ErrAuthority, 1},
		{"policy changed during authorization", func(_ *reviewAcceptedStub, r *reviewResolvedStub, _ *reviewPermissionStub) { r.drift = true }, approval.ErrAuthority, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &reviewAcceptedStub{value: source}
			r := &reviewResolvedStub{value: resolved}
			p := &reviewPermissionStub{}
			tc.change(s, r, p)
			a, err := NewComposedReviewAuthority(s, r, p)
			if err != nil {
				t.Fatal(err)
			}
			got, err := a.ResolveForReview(ctx, principal, "op", approval.DecidePermission)
			if !errors.Is(err, tc.want) || p.calls != tc.calls {
				t.Fatalf("authority error=%v want=%v access calls=%d", err, tc.want, p.calls)
			}
			if err == nil {
				hash, _ := action.ActionHash(resolved)
				actual, _ := action.ActionHash(got)
				if actual != hash || p.hash != hash || p.p != principal || p.op != "op" || p.permission != approval.DecidePermission || r.calls != 2 {
					t.Fatal("authority binding or postflight mismatch")
				}
			}
		})
	}
}
