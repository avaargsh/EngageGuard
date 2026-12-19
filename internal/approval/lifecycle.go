// Package approval defines internal lifecycle state, not execution authorization.
package approval

import (
	"errors"
	"regexp"
	"strings"
	"time"
)

var (
	ErrInvalid  = errors.New("invalid approval input")
	ErrConflict = errors.New("approval decision conflict")
	ErrInactive = errors.New("approval inactive")
	digest      = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

type Status string

const (
	Pending  Status = "PENDING"
	Approved Status = "APPROVED"
	Rejected Status = "REJECTED"
)

type Binding struct{ TenantID, OperationID, ActionHash, PolicyVersion string }
type Decision struct {
	ID         string
	ApprovalID string
	Binding    Binding
	Reviewer   string
	Outcome    Status
}
type Revocation struct {
	ID, ApprovalID string
	Binding        Binding
	Actor          string
}
type Record struct {
	ID                      string
	Binding                 Binding
	Requester               string
	Status                  Status
	Revision                uint64
	CreatedAt, ExpiresAt    time.Time
	DecisionID, Reviewer    string
	DecidedAt               time.Time
	RevocationID, RevokedBy string
	RevokedAt               time.Time
}

func validID(s string) bool {
	if len(s) == 0 || len(s) > 512 || strings.TrimSpace(s) != s {
		return false
	}
	for i := range s {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}
func (b Binding) valid() bool {
	return validID(b.TenantID) && validID(b.OperationID) && digest.MatchString(b.ActionHash) && validID(b.PolicyVersion)
}
func New(id string, binding Binding, requester string, created, expires time.Time) (Record, error) {
	if !validID(id) || !binding.valid() || !validID(requester) || created.IsZero() || !expires.After(created) {
		return Record{}, ErrInvalid
	}
	return Record{ID: id, Binding: binding, Requester: requester, Status: Pending, Revision: 1, CreatedAt: created.UTC(), ExpiresAt: expires.UTC()}, nil
}
func (r Record) valid() bool {
	if !validID(r.ID) || !r.Binding.valid() || !validID(r.Requester) || r.CreatedAt.IsZero() || !r.ExpiresAt.After(r.CreatedAt) {
		return false
	}
	revision := r.Revision
	if !r.RevokedAt.IsZero() {
		if revision < 2 || !validID(r.RevocationID) || !validID(r.RevokedBy) || r.RevokedAt.Before(r.CreatedAt) || (!r.DecidedAt.IsZero() && r.RevokedAt.Before(r.DecidedAt)) {
			return false
		}
		revision--
	} else if r.RevocationID != "" || r.RevokedBy != "" {
		return false
	}
	switch r.Status {
	case Pending:
		return revision == 1 && r.DecisionID == "" && r.Reviewer == "" && r.DecidedAt.IsZero()
	case Approved, Rejected:
		return revision == 2 && validID(r.DecisionID) && validID(r.Reviewer) && r.Requester != r.Reviewer && !r.DecidedAt.Before(r.CreatedAt) && r.DecidedAt.Before(r.ExpiresAt)
	default:
		return false
	}
}

// Decide requires a previously authenticated and authorized reviewer.
func Decide(r Record, d Decision, now time.Time) (Record, error) {
	if !r.valid() || now.IsZero() || now.Before(r.CreatedAt) || d.ApprovalID != r.ID || d.Binding != r.Binding || !validID(d.ID) || !validID(d.Reviewer) || d.Reviewer == r.Requester || (d.Outcome != Approved && d.Outcome != Rejected) {
		return Record{}, ErrInvalid
	}
	if r.Status != Pending {
		if now.Before(r.DecidedAt) {
			return Record{}, ErrInvalid
		}
		if r.DecisionID == d.ID && r.Reviewer == d.Reviewer && r.Status == d.Outcome {
			return r, nil
		}
		return Record{}, ErrConflict
	}
	if !r.RevokedAt.IsZero() || !now.Before(r.ExpiresAt) {
		return Record{}, ErrInactive
	}
	r.Status = d.Outcome
	r.Revision++
	r.DecisionID = d.ID
	r.Reviewer = d.Reviewer
	r.DecidedAt = now.UTC()
	return r, nil
}

// EffectiveApproved is a local consistency predicate, never a permit.
func (r Record) EffectiveApproved(now time.Time) bool {
	return r.valid() && r.Status == Approved && r.RevokedAt.IsZero() && !now.Before(r.DecidedAt) && now.Before(r.ExpiresAt)
}

func Revoke(r Record, v Revocation, now time.Time) (Record, error) {
	if !r.valid() || now.IsZero() || now.Before(r.CreatedAt) || (!r.DecidedAt.IsZero() && now.Before(r.DecidedAt)) || v.ApprovalID != r.ID || v.Binding != r.Binding || !validID(v.ID) || !validID(v.Actor) {
		return Record{}, ErrInvalid
	}
	if !r.RevokedAt.IsZero() {
		if now.Before(r.RevokedAt) {
			return Record{}, ErrInvalid
		}
		if r.RevocationID == v.ID && r.RevokedBy == v.Actor {
			return r, nil
		}
		return Record{}, ErrConflict
	}
	r.Revision++
	r.RevocationID = v.ID
	r.RevokedBy = v.Actor
	r.RevokedAt = now.UTC()
	return r, nil
}
