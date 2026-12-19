package action

import (
	"encoding/json"
	"errors"
	"strings"
)

// Proposed capability names are not registered or enabled by this package.
const (
	ProposedComputeCreateCapability = "compute.workload.create"
	ProposedComputeDeleteCapability = "compute.workload.delete"
	proposedComputeVersion          = "1.0.0"
	proposedComputeAudience         = "compute-control-panel"
)

var ErrComputeBindingMismatch = errors.New("protected compute binding mismatch")

// ComputeIntentBinding is a proposed comparison shape, not a wire contract.
// Expected tenant/run/owner/caller/intent must be independently resolved by
// trusted authorities. In particular CallerSubject is the authenticated CCP
// caller, not necessarily the original end-user subject in ActionRequest.
type ComputeIntentBinding struct {
	ProjectID            string `json:"project_id"`
	OwnerService         string `json:"owner_service"`
	OwnerResourceType    string `json:"owner_resource_type"`
	OwnerResourceID      string `json:"owner_resource_id"`
	CallerSubject        string `json:"caller_subject"`
	OperationKind        string `json:"operation_kind"`
	RequestDigest        string `json:"request_digest"`
	OperationCorrelation string `json:"operation_correlation"`
}

// CompareProposedComputeBinding compares the resolved Guard action with a
// separately trusted compute intent. It returns the Guard-owned ActionHash
// only for an exact match. It cannot establish provenance, current authority,
// a Permit claim, provider acceptance, or permission to perform a side effect.
func CompareProposedComputeBinding(a ActionRequest, tenant, run string, expected ComputeIntentBinding) (string, error) {
	if a.TenantID != tenant || a.RunID != run ||
		a.Capability.Version != proposedComputeVersion || a.Audience != proposedComputeAudience {
		return "", ErrComputeBindingMismatch
	}
	if len(a.Arguments) == 0 || len(a.Arguments) > maxArgumentsBytes {
		return "", ErrComputeBindingMismatch
	}
	canonical, err := canonicalJSONObject(a.Arguments)
	if err != nil {
		return "", ErrComputeBindingMismatch
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(canonical, &fields); err != nil || len(fields) != 8 {
		return "", ErrComputeBindingMismatch
	}
	for _, name := range []string{
		"project_id", "owner_service", "owner_resource_type", "owner_resource_id",
		"caller_subject", "operation_kind", "request_digest", "operation_correlation",
	} {
		if fields[name] == nil {
			return "", ErrComputeBindingMismatch
		}
	}
	var actual ComputeIntentBinding
	if err := json.Unmarshal(canonical, &actual); err != nil || actual != expected {
		return "", ErrComputeBindingMismatch
	}
	for _, v := range []string{actual.ProjectID, actual.OwnerResourceID, actual.CallerSubject} {
		if !validActionField(v) {
			return "", ErrComputeBindingMismatch
		}
	}
	switch actual.OwnerService {
	case "agent-runtime":
		if actual.OwnerResourceType != "run" || actual.OwnerResourceID != run {
			return "", ErrComputeBindingMismatch
		}
	case "sandbox-provider":
		if actual.OwnerResourceType != "sandbox-claim" {
			return "", ErrComputeBindingMismatch
		}
	default:
		return "", ErrComputeBindingMismatch
	}
	if a.ResourceRef != actual.OwnerService+"/"+actual.OwnerResourceType+"/"+actual.OwnerResourceID ||
		!strings.HasPrefix(actual.RequestDigest, "sha256:") ||
		!validSHA256(strings.TrimPrefix(actual.RequestDigest, "sha256:")) {
		return "", ErrComputeBindingMismatch
	}
	var prefix string
	switch {
	case a.Capability.ID == ProposedComputeCreateCapability && actual.OperationKind == "CREATE":
		prefix = "workload-create:"
	case a.Capability.ID == ProposedComputeDeleteCapability && actual.OperationKind == "DELETE":
		prefix = "workload-delete:"
	default:
		return "", ErrComputeBindingMismatch
	}
	if !strings.HasPrefix(actual.OperationCorrelation, prefix) ||
		!validSHA256(strings.TrimPrefix(actual.OperationCorrelation, prefix)) {
		return "", ErrComputeBindingMismatch
	}
	hash, err := ActionHash(a)
	if err != nil {
		return "", ErrComputeBindingMismatch
	}
	return hash, nil
}
