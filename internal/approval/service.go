package approval

import (
	"context"
	"errors"
	"reflect"

	"github.com/avaargsh/EngageGuard/internal/action"
)

var (
	ErrUnauthenticated = errors.New("approval identity unavailable")
	ErrForbidden       = errors.New("approval operation forbidden")
	ErrAuthority       = errors.New("approval authority unavailable")
)

// Principal comes only from a server-owned, authenticated request context.
// It must never be assembled from caller JSON or forwarded identity headers.
type Principal struct {
	TenantID, ActorID string
}

type PrincipalResolver interface {
	ResolveApprovalPrincipal(context.Context) (Principal, error)
}

type Permission string

const (
	QueryPermission  Permission = "approval.query"
	DecidePermission Permission = "approval.decide"
	RevokePermission Permission = "approval.revoke"
)

// ReviewAuthority must authorize the principal for the exact operation and
// permission, then resolve its current ActionRequest from authoritative
// state. No cache or caller-provided binding is sufficient.
type ReviewAuthority interface {
	ResolveForReview(context.Context, Principal, string, Permission) (action.ActionRequest, error)
}

type ReviewStore interface {
	Get(context.Context, Binding, string) (Record, error)
	GetByOperation(context.Context, Binding) (Record, error)
	DecideApproval(context.Context, Decision, uint64) (Record, error)
	RevokeApproval(context.Context, Revocation, uint64) (Record, error)
}

type Service struct {
	identity  PrincipalResolver
	authority ReviewAuthority
	store     ReviewStore
}

func missingDependency(v any) bool {
	if v == nil {
		return true
	}
	x := reflect.ValueOf(v)
	switch x.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return x.IsNil()
	default:
		return false
	}
}

func NewService(identity PrincipalResolver, authority ReviewAuthority, store ReviewStore) (*Service, error) {
	if missingDependency(identity) || missingDependency(authority) || missingDependency(store) {
		return nil, ErrAuthority
	}
	return &Service{identity: identity, authority: authority, store: store}, nil
}

func (s *Service) resolve(ctx context.Context, operation string, permission Permission) (Principal, Binding, error) {
	if s == nil || ctx == nil || !validID(operation) {
		return Principal{}, Binding{}, ErrInvalid
	}
	if missingDependency(s.identity) || missingDependency(s.authority) || missingDependency(s.store) {
		return Principal{}, Binding{}, ErrAuthority
	}
	if err := ctx.Err(); err != nil {
		return Principal{}, Binding{}, err
	}
	p, err := s.identity.ResolveApprovalPrincipal(ctx)
	if err != nil || !validID(p.TenantID) || !validID(p.ActorID) {
		return Principal{}, Binding{}, ErrUnauthenticated
	}
	resolved, err := s.authority.ResolveForReview(ctx, p, operation, permission)
	if errors.Is(err, ErrForbidden) {
		return Principal{}, Binding{}, ErrForbidden
	}
	if err != nil || resolved.TenantID != p.TenantID || resolved.OperationID != operation {
		return Principal{}, Binding{}, ErrAuthority
	}
	hash, err := action.ActionHash(resolved)
	if err != nil {
		return Principal{}, Binding{}, ErrAuthority
	}
	if err := ctx.Err(); err != nil {
		return Principal{}, Binding{}, err
	}
	// Authority resolution can block on independent services. Recheck the
	// authenticated principal before any ledger access: the reviewer may
	// have expired or changed while waiting for those observations.
	fresh, err := s.identity.ResolveApprovalPrincipal(ctx)
	if err != nil || fresh != p {
		return Principal{}, Binding{}, ErrUnauthenticated
	}
	if err := ctx.Err(); err != nil {
		return Principal{}, Binding{}, err
	}
	return p, Binding{TenantID: p.TenantID, OperationID: operation, ActionHash: hash, PolicyVersion: resolved.PolicyVersion}, nil
}

func checkedRecord(r Record, err error, b Binding, id string) (Record, error) {
	if err != nil {
		return Record{}, err
	}
	if !r.valid() || r.Binding != b || r.ID != id {
		return Record{}, ErrAuthority
	}
	return r, nil
}

// Query returns historical review state only, not execution authorization.
func (s *Service) Query(ctx context.Context, operation, approvalID string) (Record, error) {
	if !validID(approvalID) {
		return Record{}, ErrInvalid
	}
	_, b, err := s.resolve(ctx, operation, QueryPermission)
	if err != nil {
		return Record{}, err
	}
	r, err := s.store.Get(ctx, b, approvalID)
	return checkedRecord(r, err, b, approvalID)
}

// QueryOperation recovers the unique approval reference for an already
// authorized operation, including terminal history. It cannot enumerate
// operations, supply a caller-selected binding, or authorize execution.
func (s *Service) QueryOperation(ctx context.Context, operation string) (Record, error) {
	p, b, err := s.resolve(ctx, operation, QueryPermission)
	if err != nil {
		return Record{}, err
	}
	r, readErr := s.store.GetByOperation(ctx, b)
	// A reconnecting client must still have a valid identity when the
	// independent ledger read completes, including when no record exists.
	if err := ctx.Err(); err != nil {
		return Record{}, err
	}
	fresh, err := s.identity.ResolveApprovalPrincipal(ctx)
	if err != nil || fresh != p {
		return Record{}, ErrUnauthenticated
	}
	if err := ctx.Err(); err != nil {
		return Record{}, err
	}
	if readErr != nil {
		return Record{}, readErr
	}
	if !r.valid() || r.Binding != b {
		return Record{}, ErrAuthority
	}
	return r, nil
}

// Decide accepts only a decision identity, outcome and expected revision.
// Actor, tenant, policy and action digest are re-derived on every call.
func (s *Service) Decide(ctx context.Context, operation, approvalID, decisionID string, outcome Status, expected uint64) (Record, error) {
	if !validID(approvalID) || !validID(decisionID) || (outcome != Approved && outcome != Rejected) || expected == 0 {
		return Record{}, ErrInvalid
	}
	p, b, err := s.resolve(ctx, operation, DecidePermission)
	if err != nil {
		return Record{}, err
	}
	r, err := s.store.DecideApproval(ctx, Decision{ID: decisionID, ApprovalID: approvalID, Binding: b, Reviewer: p.ActorID, Outcome: outcome}, expected)
	r, err = checkedRecord(r, err, b, approvalID)
	if err != nil {
		return Record{}, err
	}
	if r.DecisionID != decisionID || r.Reviewer != p.ActorID || r.Status != outcome {
		return Record{}, ErrAuthority
	}
	return r, nil
}

func (s *Service) Revoke(ctx context.Context, operation, approvalID, revocationID string, expected uint64) (Record, error) {
	if !validID(approvalID) || !validID(revocationID) || expected == 0 {
		return Record{}, ErrInvalid
	}
	p, b, err := s.resolve(ctx, operation, RevokePermission)
	if err != nil {
		return Record{}, err
	}
	r, err := s.store.RevokeApproval(ctx, Revocation{ID: revocationID, ApprovalID: approvalID, Binding: b, Actor: p.ActorID}, expected)
	r, err = checkedRecord(r, err, b, approvalID)
	if err != nil {
		return Record{}, err
	}
	if r.RevocationID != revocationID || r.RevokedBy != p.ActorID || r.RevokedAt.IsZero() {
		return Record{}, ErrAuthority
	}
	return r, nil
}

func (p *Postgres) DecideApproval(ctx context.Context, d Decision, expected uint64) (Record, error) {
	return p.Ledger().Decide(ctx, d, expected)
}

func (p *Postgres) RevokeApproval(ctx context.Context, v Revocation, expected uint64) (Record, error) {
	return p.Ledger().Revoke(ctx, v, expected)
}
