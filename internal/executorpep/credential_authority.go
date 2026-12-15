package executorpep

import (
	"context"
	"time"
)

// CredentialScope identifies one exact signed credential and one operator-pinned
// Release tool binding. Neither the SPIFFE name nor the audience alone is sufficient.
type CredentialScope struct {
	Credential        ExecutorCredential
	TenantID          string
	Audience          string
	ToolBindingDigest string
}

// MaxCredentialObservationTTL limits a live registry observation, not a Permit.
const MaxCredentialObservationTTL = 30 * time.Second

// CredentialObservation is a necessary-only observation of an ACTIVE registry
// entry. A revision must change on every lifecycle or binding mutation, including
// revoke/reinstate. The registry owns the revision and expiration.
type CredentialObservation struct {
	Scope      CredentialScope
	Revision   int64
	ValidUntil time.Time
}

// Current checks the exact scope and a bounded, unexpired observation.
func (o CredentialObservation) Current(scope CredentialScope, now time.Time) bool {
	return o.Scope == scope && o.Revision > 0 && now.Before(o.ValidUntil) &&
		!o.ValidUntil.After(now.Add(MaxCredentialObservationTTL))
}

// CredentialAuthority is a read-only port for the independent credential
// lifecycle owner. Implementations must authenticate that owner, read current
// status for the complete scope on every call, and never synthesize or cache an
// ACTIVE observation. Missing or inactive state returns ErrLiveDenied; failure
// to obtain reliable evidence returns ErrUnavailable. This is not a dispatch grant.
type CredentialAuthority interface {
	ReadCurrentCredential(context.Context, CredentialScope) (CredentialObservation, error)
}
