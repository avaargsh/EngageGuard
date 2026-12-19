package approval

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/avaargsh/EngageGuard/internal/action"
)

type testIdentity struct {
	p   Principal
	err error
}

func (x *testIdentity) ResolveApprovalPrincipal(context.Context) (Principal, error) {
	return x.p, x.err
}

type testReviewAuthority struct {
	a            action.ActionRequest
	err          error
	permission   Permission
	p            Principal
	calls        int
	afterResolve func()
}

func (x *testReviewAuthority) ResolveForReview(_ context.Context, p Principal, _ string, permission Permission) (action.ActionRequest, error) {
	x.p, x.permission = p, permission
	x.calls++
	if x.afterResolve != nil {
		x.afterResolve()
	}
	return x.a, x.err
}

type testReviewStore struct {
	r           Record
	now         time.Time
	calls       int
	lastD       Decision
	lastV       Revocation
	lastRev     uint64
	lastBinding Binding
	readErr     error
	afterRead   func()
}

func (x *testReviewStore) Get(_ context.Context, _ Binding, _ string) (Record, error) {
	x.calls++
	return x.r, nil
}
func (x *testReviewStore) GetByOperation(_ context.Context, b Binding) (Record, error) {
	x.calls++
	x.lastBinding = b
	if x.afterRead != nil {
		x.afterRead()
	}
	return x.r, x.readErr
}
func (x *testReviewStore) DecideApproval(_ context.Context, d Decision, rev uint64) (Record, error) {
	x.calls++
	x.lastD, x.lastRev = d, rev
	return Decide(x.r, d, x.now)
}
func (x *testReviewStore) RevokeApproval(_ context.Context, v Revocation, rev uint64) (Record, error) {
	x.calls++
	x.lastV, x.lastRev = v, rev
	return Revoke(x.r, v, x.now)
}

func reviewActionFixture() action.ActionRequest {
	return action.ActionRequest{
		SchemaVersion: "action-request.v1",
		TenantID:      "tenant-a",
		SubjectID:     "subject",
		ActorID:       "requester",
		WorkloadID:    "workload",
		AgentID:       "agent",
		RunID:         "run",
		DecisionID:    "decision",
		PlanID:        "plan",
		PlanHash:      strings.Repeat("a", 64),
		StepID:        "step",
		OperationID:   "op",
		Capability: action.ActionCapabilityRef{
			ID: "sre.metrics.read", Version: "1.0.0", ContractSHA256: strings.Repeat("b", 64),
		},
		ResourceRef:       "resource",
		Arguments:         []byte("{}"),
		ToolBindingDigest: strings.Repeat("c", 64),
		PolicyVersion:     "policy-1",
		Audience:          "executor",
	}
}

func TestReviewServiceAuthorityBoundary(t *testing.T) {
	ctx := context.Background()
	a := reviewActionFixture()
	hash, err := action.ActionHash(a)
	if err != nil {
		t.Fatal(err)
	}
	b := Binding{TenantID: a.TenantID, OperationID: a.OperationID, ActionHash: hash, PolicyVersion: a.PolicyVersion}
	now := time.Now().UTC()
	initial, err := New("approval", b, "requester", now, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		run  func(*testing.T, *Service, *testIdentity, *testReviewAuthority, *testReviewStore)
	}{
		{"trusted decision binding", func(t *testing.T, s *Service, i *testIdentity, a *testReviewAuthority, l *testReviewStore) {
			got, err := s.Decide(ctx, "op", "approval", "d1", Approved, 1)
			if err != nil || got.Status != Approved || l.lastD.Binding != b || l.lastD.Reviewer != i.p.ActorID || l.lastRev != 1 || a.permission != DecidePermission {
				t.Fatalf("wrong decision binding: %+v %v", got, err)
			}
		}},
		{"query permission", func(t *testing.T, s *Service, _ *testIdentity, a *testReviewAuthority, l *testReviewStore) {
			if got, err := s.Query(ctx, "op", "approval"); err != nil || got != initial || a.permission != QueryPermission || l.calls != 1 {
				t.Fatalf("query: %+v %v", got, err)
			}
		}},
		{"authority outage", func(t *testing.T, s *Service, _ *testIdentity, a *testReviewAuthority, l *testReviewStore) {
			a.err = errors.New("offline")
			if _, err := s.Decide(ctx, "op", "approval", "d1", Approved, 1); !errors.Is(err, ErrAuthority) || l.calls != 0 {
				t.Fatalf("outage: %v, calls=%d", err, l.calls)
			}
		}},
		{"permission denied", func(t *testing.T, s *Service, _ *testIdentity, a *testReviewAuthority, l *testReviewStore) {
			a.err = ErrForbidden
			if _, err := s.Revoke(ctx, "op", "approval", "r1", 1); !errors.Is(err, ErrForbidden) || l.calls != 0 {
				t.Fatalf("denial: %v", err)
			}
		}},
		{"cross tenant source", func(t *testing.T, s *Service, _ *testIdentity, a *testReviewAuthority, l *testReviewStore) {
			a.a.TenantID = "tenant-b"
			if _, err := s.Query(ctx, "op", "approval"); !errors.Is(err, ErrAuthority) || l.calls != 0 {
				t.Fatalf("tenant mismatch: %v", err)
			}
		}},
		{"wrong operation source", func(t *testing.T, s *Service, _ *testIdentity, a *testReviewAuthority, l *testReviewStore) {
			a.a.OperationID = "other"
			if _, err := s.Query(ctx, "op", "approval"); !errors.Is(err, ErrAuthority) || l.calls != 0 {
				t.Fatalf("operation mismatch: %v", err)
			}
		}},
		{"policy drift rejects stale evidence", func(t *testing.T, s *Service, _ *testIdentity, a *testReviewAuthority, l *testReviewStore) {
			a.a.PolicyVersion = "policy-2"
			if _, err := s.Query(ctx, "op", "approval"); !errors.Is(err, ErrAuthority) {
				t.Fatalf("stale evidence: %v", err)
			}
		}},
		{"identity unavailable", func(t *testing.T, s *Service, i *testIdentity, a *testReviewAuthority, l *testReviewStore) {
			i.err = errors.New("offline")
			if _, err := s.Query(ctx, "op", "approval"); !errors.Is(err, ErrUnauthenticated) || a.calls != 0 || l.calls != 0 {
				t.Fatalf("unauthenticated: %v", err)
			}
		}},
		{"self approval rejected", func(t *testing.T, s *Service, i *testIdentity, _ *testReviewAuthority, l *testReviewStore) {
			i.p.ActorID = initial.Requester
			if _, err := s.Decide(ctx, "op", "approval", "d1", Approved, 1); !errors.Is(err, ErrInvalid) || l.lastD.Reviewer != initial.Requester {
				t.Fatalf("self approval: %v", err)
			}
		}},
		{"revocation principal", func(t *testing.T, s *Service, i *testIdentity, a *testReviewAuthority, l *testReviewStore) {
			got, err := s.Revoke(ctx, "op", "approval", "r1", 1)
			if err != nil || got.RevokedAt.IsZero() || l.lastV.Actor != i.p.ActorID || l.lastV.Binding != b || a.permission != RevokePermission {
				t.Fatalf("revocation: %+v %v", got, err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			i := &testIdentity{p: Principal{TenantID: b.TenantID, ActorID: "reviewer"}}
			a := &testReviewAuthority{a: a}
			l := &testReviewStore{r: initial, now: now.Add(time.Second)}
			s, err := NewService(i, a, l)
			if err != nil {
				t.Fatal(err)
			}
			tc.run(t, s, i, a, l)
		})
	}
}

// Exercise the service boundary with deterministic identity loss during
// authority resolution, rather than relying on wall-clock sleeps.
func TestReviewServiceIdentityPostflight(t *testing.T) {
	ctx := context.Background()
	a := reviewActionFixture()
	for _, tc := range []struct {
		name   string
		change func(*testIdentity)
	}{
		{"expired", func(i *testIdentity) { i.err = ErrUnauthenticated }},
		{"actor_changed", func(i *testIdentity) { i.p.ActorID = "different-reviewer" }},
		{"tenant_changed", func(i *testIdentity) { i.p.TenantID = "different-tenant" }},
	} {
		for _, permission := range []Permission{QueryPermission, DecidePermission, RevokePermission} {
			t.Run(tc.name+"/"+string(permission), func(t *testing.T) {
				i := &testIdentity{p: Principal{TenantID: a.TenantID, ActorID: "reviewer"}}
				authority := &testReviewAuthority{a: a, afterResolve: func() { tc.change(i) }}
				store := &testReviewStore{}
				s, err := NewService(i, authority, store)
				if err != nil {
					t.Fatal(err)
				}
				switch permission {
				case QueryPermission:
					_, err = s.Query(ctx, a.OperationID, "approval")
				case DecidePermission:
					_, err = s.Decide(ctx, a.OperationID, "approval", "decision", Approved, 1)
				case RevokePermission:
					_, err = s.Revoke(ctx, a.OperationID, "approval", "revocation", 1)
				}
				if !errors.Is(err, ErrUnauthenticated) || authority.calls != 1 || store.calls != 0 {
					t.Fatalf("postflight must deny before ledger access: error=%v authority=%d store=%d", err, authority.calls, store.calls)
				}
			})
		}
	}
}

func TestQueryOperationAuthorityBoundary(t *testing.T) {
	ctx := context.Background()
	a := reviewActionFixture()
	hash, err := action.ActionHash(a)
	if err != nil {
		t.Fatal(err)
	}
	b := Binding{a.TenantID, a.OperationID, hash, a.PolicyVersion}
	now := time.Now().UTC()
	r, err := New("approval", b, a.ActorID, now, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		change func(*testIdentity, *testReviewAuthority, *testReviewStore)
		want   error
		calls  int
	}{
		{"reconnect", func(*testIdentity, *testReviewAuthority, *testReviewStore) {}, nil, 1},
		{"missing", func(_ *testIdentity, _ *testReviewAuthority, l *testReviewStore) { l.readErr = ErrNotFound }, ErrNotFound, 1},
		{"unauthenticated", func(i *testIdentity, _ *testReviewAuthority, _ *testReviewStore) { i.err = ErrUnauthenticated }, ErrUnauthenticated, 0},
		{"forbidden", func(_ *testIdentity, a *testReviewAuthority, _ *testReviewStore) { a.err = ErrForbidden }, ErrForbidden, 0},
		{"cross tenant authority", func(_ *testIdentity, a *testReviewAuthority, _ *testReviewStore) { a.a.TenantID = "other" }, ErrAuthority, 0},
		{"wrong operation", func(_ *testIdentity, a *testReviewAuthority, _ *testReviewStore) { a.a.OperationID = "other" }, ErrAuthority, 0},
		{"identity expired during authority", func(i *testIdentity, a *testReviewAuthority, _ *testReviewStore) {
			a.afterResolve = func() { i.err = ErrUnauthenticated }
		}, ErrUnauthenticated, 0},
		{"identity expired during read", func(i *testIdentity, _ *testReviewAuthority, l *testReviewStore) {
			l.afterRead = func() { i.err = ErrUnauthenticated }
		}, ErrUnauthenticated, 1},
		{"identity changed during missing read", func(i *testIdentity, _ *testReviewAuthority, l *testReviewStore) {
			l.readErr = ErrNotFound
			l.afterRead = func() { i.p.ActorID = "other" }
		}, ErrUnauthenticated, 1},
		{"wrong record tenant", func(_ *testIdentity, _ *testReviewAuthority, l *testReviewStore) { l.r.Binding.TenantID = "other" }, ErrAuthority, 1},
		{"wrong record action", func(_ *testIdentity, _ *testReviewAuthority, l *testReviewStore) {
			l.r.Binding.ActionHash = strings.Repeat("0", 64)
		}, ErrAuthority, 1},
		{"wrong record policy", func(_ *testIdentity, _ *testReviewAuthority, l *testReviewStore) { l.r.Binding.PolicyVersion = "p2" }, ErrAuthority, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			i := &testIdentity{p: Principal{TenantID: b.TenantID, ActorID: "reviewer"}}
			authority := &testReviewAuthority{a: a}
			store := &testReviewStore{r: r}
			tc.change(i, authority, store)
			service, err := NewService(i, authority, store)
			if err != nil {
				t.Fatal(err)
			}
			got, err := service.QueryOperation(ctx, b.OperationID)
			if !errors.Is(err, tc.want) || store.calls != tc.calls {
				t.Fatalf("query=%+v err=%v calls=%d want=%v/%d", got, err, store.calls, tc.want, tc.calls)
			}
			if tc.want == nil && (got != r || store.lastBinding != b || authority.permission != QueryPermission) {
				t.Fatalf("wrong binding: got=%+v b=%+v permission=%s", got, store.lastBinding, authority.permission)
			}
			if tc.want != nil && got != (Record{}) {
				t.Fatal("failed query disclosed a record")
			}
		})
	}
}
