package admission

import (
	"context"
	"crypto/sha256"
	"net/http"
)

// originalRuntimeIdentity is a point-in-time admission identity observation.
// It is not a complete ActionRequest, authorization to execute, or proof of
// current certificate revocation status. A future ledger must bind it to the
// exact operation and submission digest in the acceptance transaction.
type originalRuntimeIdentity struct {
	SchemaVersion   string
	Principal       Principal
	SPIFFEID        string
	TrustRootSHA256 [32]byte
}

// resolveOriginalRuntimeIdentity is deliberately restricted to the concrete
// pinned SPIFFE resolver; a generic PrincipalResolver or unpinned test
// resolver cannot mint original admission provenance.
func (s *SPIFFEMTLSResolver) resolveOriginalRuntimeIdentity(ctx context.Context, request *http.Request) (originalRuntimeIdentity, error) {
	var zero originalRuntimeIdentity
	if s == nil || ctx == nil || ctx.Err() != nil || len(s.trustedRootPins) == 0 {
		return zero, ErrUnauthenticated
	}
	principal, err := s.ResolvePrincipal(ctx, request)
	if err != nil || ctx.Err() != nil {
		return zero, ErrUnauthenticated
	}
	state := request.TLS
	leaf := state.PeerCertificates[0]
	var pin [32]byte
	found := false
	for _, chain := range state.VerifiedChains {
		if len(chain) == 0 || chain[0] == nil || !chain[0].Equal(leaf) {
			continue
		}
		root := chain[len(chain)-1]
		if root == nil || len(root.Raw) == 0 {
			continue
		}
		candidate := sha256.Sum256(root.Raw)
		if _, trusted := s.trustedRootPins[candidate]; !trusted {
			continue
		}
		// Multiple distinct trusted roots would make the recorded
		// provenance depend on chain enumeration order.
		if found && candidate != pin {
			return zero, ErrUnauthenticated
		}
		pin, found = candidate, true
	}
	if !found || ctx.Err() != nil {
		return zero, ErrUnauthenticated
	}
	result := originalRuntimeIdentity{
		SchemaVersion:   "guard.original-runtime-identity.v1",
		Principal:       principal,
		SPIFFEID:        leaf.URIs[0].String(),
		TrustRootSHA256: pin,
	}
	if !s.matchesOriginalRuntimeIdentity(result) || ctx.Err() != nil {
		return zero, ErrUnauthenticated
	}
	return result, nil
}

// matchesOriginalRuntimeIdentity compares against this immutable configured
// binding only. It is not a live binding registry, revocation feed, or proof
// that the supplied record was authentically persisted.
func (s *SPIFFEMTLSResolver) matchesOriginalRuntimeIdentity(identity originalRuntimeIdentity) bool {
	if s == nil || identity.SchemaVersion != "guard.original-runtime-identity.v1" {
		return false
	}
	if _, err := validateRuntimeSPIFFE(identity.SPIFFEID, s.trustDomain); err != nil {
		return false
	}
	if _, trusted := s.trustedRootPins[identity.TrustRootSHA256]; !trusted {
		return false
	}
	current, known := s.bindings[identity.SPIFFEID]
	return known && current == identity.Principal
}
