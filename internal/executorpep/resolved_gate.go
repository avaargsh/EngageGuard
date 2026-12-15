package executorpep

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/avaargsh/EngageGuard/internal/action"
	"github.com/avaargsh/EngageGuard/internal/issuer"
)

// ResolvedLedger reads the exact v1 claim, immutable issuance evidence,
// attempt and audit. A positive read is necessary, not a dispatch grant.
type ResolvedLedger interface {
	InspectResolvedPreEffectAuthority(context.Context, string, string, action.ActionRequest, issuer.Authorization) error
}

// ExecutorCredential is derived only from the transport-verified signed
// certificate and operator-pinned root. A renewed certificate with the same
// SPIFFE ID is a distinct credential; a live authority must check this exact
// leaf and trust root, not just the workload name.
type ExecutorCredential struct {
	SPIFFEID        string
	LeafSHA256      [32]byte
	TrustRootSHA256 [32]byte
}

// ResolvedBinding pins one exact signed Release tool binding in addition to
// the executor identity. Audience alone is not a tool binding.
type ResolvedBinding struct {
	Binding
	ToolBindingDigest string
}

var resolvedBindingDigestRE = regexp.MustCompile("^[0-9a-f]{64}$")

// ResolvedLiveAuthority must independently re-read all current authorities,
// including capability, approval and risk. The separate CredentialAuthority
// must read exact executor credential and tool binding state.
// Return the complete current issuance authority identity, not an error-only
// success. An old Permit or caller-supplied ActionHash is not sufficient.
type ResolvedLiveAuthority interface {
	VerifyResolvedCurrent(context.Context, ExecutorCredential, string, string, action.ActionRequest) (issuer.Authorization, error)
}

// ResolvedGate is a necessary-only preflight for ActionRequest v1.
// It has no provider client, Permit issuer or effect dispatch interface.
type ResolvedGate struct {
	binding    ResolvedBinding
	ledger     ResolvedLedger
	live       ResolvedLiveAuthority
	credential CredentialAuthority
}

func NewResolvedGate(binding ResolvedBinding, ledger ResolvedLedger, live ResolvedLiveAuthority, credential CredentialAuthority) (*ResolvedGate, error) {
	if missingAuthority(ledger) || missingAuthority(live) || missingAuthority(credential) || !resolvedBindingDigestRE.MatchString(binding.ToolBindingDigest) {
		return nil, ErrUnavailable
	}
	pinned, err := pinBinding(binding.Binding)
	if err != nil {
		return nil, err
	}
	binding.Binding = pinned
	return &ResolvedGate{binding: binding, ledger: ledger, live: live, credential: credential}, nil
}

func verifiedExecutorCredential(binding Binding, peer *tls.ConnectionState) (ExecutorCredential, bool) {
	if !verifiedExecutor(binding, peer) {
		return ExecutorCredential{}, false
	}
	return ExecutorCredential{
		SPIFFEID:        binding.ExecutorSPIFFEID,
		LeafSHA256:      sha256.Sum256(peer.PeerCertificates[0].Raw),
		TrustRootSHA256: sha256.Sum256(binding.ClientRoot.Raw),
	}, true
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
	if g == nil || missingAuthority(g.ledger) || missingAuthority(g.live) || missingAuthority(g.credential) || ctx == nil {
		return ErrUnavailable
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("%w: context: %w", ErrUnavailable, err)
	}
	credential, verified := verifiedExecutorCredential(g.binding.Binding, peer)
	if !verified || resolved.TenantID != g.binding.TenantID || resolved.Audience != g.binding.Audience ||
		resolved.ToolBindingDigest != g.binding.ToolBindingDigest ||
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
	// A TLS connection has one signed peer credential. Revalidate before
	// each read and after the final read; even a different valid leaf with
	// the same SPIFFE ID cannot replace the credential mid-observation.
	unchanged := func() bool {
		current, ok := verifiedExecutorCredential(g.binding.Binding, peer)
		return ok && current == credential
	}
	scope := CredentialScope{
		Credential: credential, TenantID: resolved.TenantID, Audience: resolved.Audience,
		ToolBindingDigest: resolved.ToolBindingDigest,
	}
	var first CredentialObservation
	var deadline time.Time
	observeCredential := func() error {
		if err := ctx.Err(); err != nil {
			return ErrUnavailable
		}
		if !unchanged() {
			return ErrLiveDenied
		}
		observation, err := g.credential.ReadCurrentCredential(ctx, scope)
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return ErrUnavailable
		}
		now := time.Now()
		if !unchanged() || !observation.Current(scope, now) {
			return ErrLiveDenied
		}
		if first.Revision == 0 {
			first = observation
			deadline = observation.ValidUntil
		} else if observation.Revision != first.Revision || !now.Before(deadline) {
			return ErrLiveDenied
		} else if observation.ValidUntil.Before(deadline) {
			deadline = observation.ValidUntil
		}
		return nil
	}
	var current issuer.Authorization
	var authorityDeadline time.Time
	if err := checkFresh(ctx, peer, g.binding.Binding,
		func() error {
			if !unchanged() {
				return ErrLiveDenied
			}
			if err := observeCredential(); err != nil {
				return err
			}
			observed, err := g.live.VerifyResolvedCurrent(ctx, credential, permitID, attemptID, cloneResolved(resolved))
			if err != nil {
				return err
			}
			if ctx.Err() != nil {
				return ErrUnavailable
			}
			now := time.Now()
			if !observed.MatchesResolvedAction(resolved, now) {
				return ErrLiveDenied
			}
			if authorityDeadline.IsZero() {
				authorityDeadline = observed.ValidUntil
			} else {
				previousIdentity, observedIdentity := current, observed
				previousIdentity.ValidUntil, observedIdentity.ValidUntil = time.Time{}, time.Time{}
				if previousIdentity != observedIdentity || !now.Before(authorityDeadline) {
					return ErrLiveDenied
				}
				if observed.ValidUntil.Before(authorityDeadline) {
					authorityDeadline = observed.ValidUntil
				}
			}
			current = observed
			current.ValidUntil = authorityDeadline
			return nil
		},
		func() error {
			if !unchanged() {
				return ErrBlocked
			}
			return g.ledger.InspectResolvedPreEffectAuthority(ctx, permitID, attemptID, cloneResolved(resolved), current)
		}); err != nil {
		return err
	}
	// Fence the final ledger observation with a third fresh credential read.
	// This is still not atomic with any subsequent external effect.
	if err := observeCredential(); err != nil {
		if errors.Is(err, ErrLiveDenied) {
			return fmt.Errorf("%w: credential authority denied: %w", ErrBlocked, err)
		}
		return fmt.Errorf("%w: credential authority unavailable: %w", ErrUnavailable, err)
	}
	now := time.Now()
	if !unchanged() || !now.Before(deadline) || !now.Before(authorityDeadline) {
		return ErrBlocked
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("%w: context: %w", ErrUnavailable, err)
	}
	return nil
}
