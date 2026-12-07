package admission

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"

	"github.com/avaargsh/EngageGuard/internal/acceptance/postgres"
	"github.com/avaargsh/EngageGuard/internal/action"
)

// These residual fields must be resolved by their owning current authorities.
// No production implementation or default for these fields exists here.
type currentReviewBindings struct {
	ToolBindingDigest string
	Audience          string
}

type resolveCurrentReviewBindings func(context.Context, Principal, verifiedRunAuthority, postgres.Operation, action.ActionSubmission) (currentReviewBindings, error)

// originalIdentityReviewActionSource is an opt-in candidate, not a listener
// or a reviewer permission authority. It has no approval/Permit dependency.
// Its binding comparison uses the currently configured immutable SPIFFE map,
// not a live certificate revocation registry.
type originalIdentityReviewActionSource struct {
	reader   *postgres.OriginalIdentityCandidateReader
	bindings *SPIFFEMTLSResolver
	verifier *ComposedRunVerifier
	resolve  resolveCurrentReviewBindings
}

var _ AcceptedReviewSource = (*originalIdentityReviewActionSource)(nil)
var _ ReviewActionSource = (*originalIdentityReviewActionSource)(nil)

func newOriginalIdentityReviewActionSource(reader *postgres.OriginalIdentityCandidateReader, bindings *SPIFFEMTLSResolver, verifier *ComposedRunVerifier, resolve resolveCurrentReviewBindings) (*originalIdentityReviewActionSource, error) {
	if reader == nil || bindings == nil || len(bindings.trustedRootPins) == 0 || verifier == nil || resolve == nil {
		return nil, ErrAuthorityUnavailable
	}
	// The error-only CapabilityAuthority contract cannot establish a
	// contract digest, policy revision or admission subject for review. Require the pinned ACP
	// client, without changing the legacy admission verifier contract.
	if client, ok := verifier.capability.(*ACPCapabilityClient); !ok || client == nil {
		return nil, ErrAuthorityUnavailable
	}
	return &originalIdentityReviewActionSource{reader: reader, bindings: bindings, verifier: verifier, resolve: resolve}, nil
}

// This is historical recovery only. A missing original identity is not
// substituted with the legacy accepted-submission reader.
func (s *originalIdentityReviewActionSource) ReadAcceptedSubmission(ctx context.Context, tenant, operation string) (postgres.AcceptedSubmission, error) {
	if s == nil || s.reader == nil || ctx == nil || ctx.Err() != nil {
		return postgres.AcceptedSubmission{}, ErrAuthorityUnavailable
	}
	accepted, _, err := s.reader.ReadOriginalIdentity(ctx, tenant, operation)
	return accepted, err
}

func (s *originalIdentityReviewActionSource) readBound(ctx context.Context, expected postgres.AcceptedSubmission) (postgres.OriginalRuntimeIdentity, Principal, error) {
	var zero postgres.OriginalRuntimeIdentity
	fresh, identity, err := s.reader.ReadOriginalIdentity(ctx, expected.Operation.TenantID, expected.Operation.OperationID)
	if errors.Is(err, postgres.ErrSnapshotMissing) {
		return zero, Principal{}, ErrForbidden
	}
	if err != nil || ctx.Err() != nil {
		return zero, Principal{}, ErrAuthorityUnavailable
	}
	if fresh.Operation != expected.Operation || !bytes.Equal(fresh.Raw, expected.Raw) ||
		identity.TenantID != expected.Operation.TenantID {
		return zero, Principal{}, ErrForbidden
	}
	root, err := hex.DecodeString(identity.TrustRootSHA256)
	if err != nil || len(root) != 32 {
		return zero, Principal{}, ErrForbidden
	}
	p := Principal{
		TenantID: identity.TenantID, SubjectID: identity.SubjectID, ActorID: identity.ActorID,
		WorkloadID: identity.WorkloadID, ServiceID: identity.ServiceID,
	}
	observed := originalRuntimeIdentity{
		SchemaVersion: identity.SchemaVersion, Principal: p, SPIFFEID: identity.SPIFFEID,
		TrustRootSHA256: [32]byte(root),
	}
	if !s.bindings.matchesOriginalRuntimeIdentity(observed) {
		return zero, Principal{}, ErrForbidden
	}
	return identity, p, nil
}

func (s *originalIdentityReviewActionSource) ResolveReviewAction(ctx context.Context, accepted postgres.AcceptedSubmission) (action.ActionRequest, error) {
	var zero action.ActionRequest
	if s == nil || s.reader == nil || s.bindings == nil || s.verifier == nil || s.resolve == nil || ctx == nil || ctx.Err() != nil {
		return zero, ErrAuthorityUnavailable
	}
	// Own the exact source bytes across all independent observations.
	accepted.Raw = append([]byte(nil), accepted.Raw...)
	identity, principal, err := s.readBound(ctx, accepted)
	if err != nil {
		return zero, err
	}
	submission, err := action.ParseActionSubmission(accepted.Raw)
	if err != nil {
		return zero, ErrForbidden
	}
	first, err := s.verifier.verifySubmission(ctx, principal, submission, true)
	if err != nil {
		return zero, err
	}
	if !canonicalSHA256(first.Capability.ContractSHA256) || !validACPAuthorityIdentifier(first.Capability.PolicyRevision) ||
		!validACPAuthorityIdentifier(first.Capability.SubjectID) {
		return zero, ErrAuthorityUnavailable
	}
	// The ACP receipt supplies the original admission subject; the Runtime
	// transport actor/workload remain distinct. Residual bindings do not
	// get to supply or override any of these identities.
	input := submission
	input.Arguments = append([]byte(nil), submission.Arguments...)
	bindings, err := s.resolve(ctx, principal, first, accepted.Operation, input)
	if err != nil {
		return zero, verifyAuthorityFailure("current review bindings", err)
	}
	if ctx.Err() != nil {
		return zero, ErrAuthorityUnavailable
	}
	resolved := action.ActionRequest{
		SchemaVersion:     "action-request.v1",
		TenantID:          principal.TenantID,
		SubjectID:         first.Capability.SubjectID,
		ActorID:           principal.ActorID,
		WorkloadID:        principal.WorkloadID,
		AgentID:           first.Run.AgentID,
		RunID:             submission.RunID,
		DecisionID:        submission.DecisionID,
		PlanID:            submission.PlanID,
		PlanHash:          submission.PlanHash,
		StepID:            submission.StepID,
		OperationID:       accepted.Operation.OperationID,
		Capability:        action.ActionCapabilityRef{ID: submission.Capability.ID, Version: submission.Capability.Version, ContractSHA256: first.Capability.ContractSHA256},
		ResourceRef:       submission.ResourceRef,
		Arguments:         submission.Arguments,
		ToolBindingDigest: bindings.ToolBindingDigest,
		PolicyVersion:     first.Capability.PolicyRevision,
		Audience:          bindings.Audience,
	}
	if _, err := action.ActionHash(resolved); err != nil {
		return zero, ErrForbidden
	}
	last, err := s.verifier.verifySubmission(ctx, principal, submission, true)
	if err != nil {
		return zero, err
	}
	// Includes both independently validated ACP contract/policy/subject observations.
	if first != last {
		return zero, ErrForbidden
	}
	finalIdentity, finalPrincipal, err := s.readBound(ctx, accepted)
	if err != nil {
		return zero, err
	}
	if identity != finalIdentity || principal != finalPrincipal {
		return zero, ErrForbidden
	}
	if ctx.Err() != nil {
		return zero, ErrAuthorityUnavailable
	}
	return resolved, nil
}
