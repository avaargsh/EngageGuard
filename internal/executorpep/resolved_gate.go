package executorpep

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"

	"github.com/avaargsh/EngageGuard/internal/action"
)

// ResolvedLedger reads the exact v1 claim, immutable issuance evidence,
// attempt and audit. A positive read is necessary, not a dispatch grant.
type ResolvedLedger interface {
	InspectResolvedPreEffectLedger(context.Context, string, string, action.ActionRequest) error
}

// ResolvedLiveAuthority must independently re-read all current authorities,
// including capability, approval, risk and executor revocation. An old
// Permit or a caller-supplied ActionHash is not sufficient.
type ResolvedLiveAuthority interface {
	VerifyResolvedCurrent(context.Context, string, string, string, action.ActionRequest) error
}

// ResolvedGate is a necessary-only preflight for ActionRequest v1.
// It has no provider client, Permit issuer or effect dispatch interface.
type ResolvedGate struct {
	binding Binding
	ledger  ResolvedLedger
	live    ResolvedLiveAuthority
}

func NewResolvedGate(binding Binding, ledger ResolvedLedger, live ResolvedLiveAuthority) (*ResolvedGate, error) {
	if missingAuthority(ledger) || missingAuthority(live) {
		return nil, ErrUnavailable
	}
	pinned, err := pinBinding(binding)
	if err != nil {
		return nil, err
	}
	return &ResolvedGate{binding: pinned, ledger: ledger, live: live}, nil
}

func cloneResolved(a action.ActionRequest) action.ActionRequest {
	a.Arguments = bytes.Clone(a.Arguments)
	return a
}

// Check never authorizes dispatch. The caller must provide a resolved action
// from trusted state, a transport-verified mTLS peer and actual independent
// authority implementations. The final observation is not atomic with a
// later effect. Missing, revoked or uncertain authority must fail closed.
func (g *ResolvedGate) Check(ctx context.Context, peer *tls.ConnectionState, permitID, attemptID string, resolved action.ActionRequest) error {
	if g == nil || missingAuthority(g.ledger) || missingAuthority(g.live) || ctx == nil {
		return ErrUnavailable
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("%w: context: %w", ErrUnavailable, err)
	}
	if !verifiedExecutor(g.binding, peer) ||
		resolved.TenantID != g.binding.TenantID || resolved.Audience != g.binding.Audience ||
		!uuidRE.MatchString(permitID) || !uuidRE.MatchString(attemptID) ||
		!uuidRE.MatchString(resolved.OperationID) {
		return ErrBlocked
	}
	// Freeze the mutable argument bytes before validation. Each authority
	// receives its own copy so it cannot alter a subsequent observation.
	resolved = cloneResolved(resolved)
	if _, err := action.ActionHash(resolved); err != nil {
		return ErrBlocked
	}
	return checkFresh(ctx, peer, g.binding,
		func() error {
			return g.live.VerifyResolvedCurrent(ctx, g.binding.ExecutorSPIFFEID, permitID, attemptID, cloneResolved(resolved))
		},
		func() error {
			return g.ledger.InspectResolvedPreEffectLedger(ctx, permitID, attemptID, cloneResolved(resolved))
		})
}
