package executorpep

import (
	"context"
	"errors"

	"github.com/avaargsh/EngageGuard/internal/action"
	"github.com/avaargsh/EngageGuard/internal/issuer"
)

// IssuerLiveAuthority reuses the existing independently authenticated issuer
// authority read contract without invoking Permit issuance or persistence.
// The gate compares the result with the exact claimed immutable evidence and
// checks the independently owned executor credential separately.
type IssuerLiveAuthority struct {
	source issuer.Authority
}

func NewIssuerLiveAuthority(source issuer.Authority) (*IssuerLiveAuthority, error) {
	if missingAuthority(source) {
		return nil, ErrUnavailable
	}
	return &IssuerLiveAuthority{source: source}, nil
}

func (a *IssuerLiveAuthority) VerifyResolvedCurrent(ctx context.Context, _ ExecutorCredential, _, _ string, resolved action.ActionRequest) (issuer.Authorization, error) {
	if a == nil || missingAuthority(a.source) || ctx == nil || ctx.Err() != nil {
		return issuer.Authorization{}, ErrUnavailable
	}
	current, err := a.source.VerifyIssue(ctx, resolved)
	if ctx.Err() != nil {
		return issuer.Authorization{}, ErrUnavailable
	}
	if errors.Is(err, issuer.ErrDenied) || errors.Is(err, issuer.ErrConflict) {
		return issuer.Authorization{}, ErrLiveDenied
	}
	if err != nil {
		return issuer.Authorization{}, ErrUnavailable
	}
	return current, nil
}

var _ ResolvedLiveAuthority = (*IssuerLiveAuthority)(nil)
