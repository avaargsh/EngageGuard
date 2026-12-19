package approval

import (
	"context"
	"errors"
	"time"
)

var (
	ErrNotFound      = errors.New("approval not found")
	ErrCommitUnknown = errors.New("approval commit outcome unknown; reconcile with same identity")
)

type ledgerTx interface {
	current() (Record, error)
	clock() (time.Time, error)
	append(Record, uint64) error
}
type ledgerBackend interface {
	transact(context.Context, Binding, string, func(ledgerTx) (Record, error)) (Record, error)
}

// Ledger is internal persistence orchestration, not an authorization API.
type Ledger struct{ backend ledgerBackend }

func (l *Ledger) change(ctx context.Context, b Binding, id string, expected uint64, transition func(Record, time.Time) (Record, error)) (Record, error) {
	if l == nil || l.backend == nil || ctx == nil || !b.valid() || !validID(id) || expected == 0 {
		return Record{}, ErrInvalid
	}
	return l.backend.transact(ctx, b, id, func(tx ledgerTx) (Record, error) {
		old, err := tx.current()
		if err != nil {
			return Record{}, err
		}
		if old.ID != id || old.Binding != b || !old.valid() {
			return Record{}, ErrInvalid
		}
		now, err := tx.clock()
		if err != nil {
			return Record{}, err
		}
		next, err := transition(old, now)
		if err != nil {
			return Record{}, err
		}
		if next == old {
			return old, nil
		}
		if old.Revision != expected {
			return Record{}, ErrConflict
		}
		if err = tx.append(next, expected); err != nil {
			return Record{}, err
		}
		return next, nil
	})
}
func (l *Ledger) Decide(ctx context.Context, d Decision, expected uint64) (Record, error) {
	return l.change(ctx, d.Binding, d.ApprovalID, expected, func(r Record, n time.Time) (Record, error) { return Decide(r, d, n) })
}
func (l *Ledger) Revoke(ctx context.Context, v Revocation, expected uint64) (Record, error) {
	return l.change(ctx, v.Binding, v.ApprovalID, expected, func(r Record, n time.Time) (Record, error) { return Revoke(r, v, n) })
}
