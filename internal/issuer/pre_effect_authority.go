package issuer

import (
	"time"

	"github.com/avaargsh/EngageGuard/internal/action"
)

// MatchesResolvedAction validates the complete value-only current authorization
// against a trusted resolved action. It does not authorize issuance, claim or
// dispatch. The ledger must additionally match the immutable issuance evidence.
func (a Authorization) MatchesResolvedAction(resolved action.ActionRequest, now time.Time) bool {
	hash, err := action.ActionHash(resolved)
	if err != nil || !identityRE.MatchString(resolved.TenantID) ||
		!permitIDRE.MatchString(resolved.OperationID) || now.IsZero() || !now.Before(a.ValidUntil) {
		return false
	}
	if resolved.Capability.ID == action.SandboxOCIStartCapability {
		binding, err := resolved.OCIStartBinding()
		if err != nil || binding.RuntimeAttemptID != a.RuntimeAttemptID {
			return false
		}
	}
	return a.TenantID == resolved.TenantID && a.RunID == resolved.RunID &&
		a.DecisionID == resolved.DecisionID && a.PlanID == resolved.PlanID &&
		a.PlanHash == resolved.PlanHash && a.StepID == resolved.StepID &&
		a.CapabilityID == resolved.Capability.ID && a.CapabilityVersion == resolved.Capability.Version &&
		a.CapabilityContractSHA256 == resolved.Capability.ContractSHA256 &&
		a.ActionHash == hash && a.ToolBindingDigest == resolved.ToolBindingDigest &&
		a.PolicyVersion == resolved.PolicyVersion && a.Audience == resolved.Audience &&
		validEvidence(a.RunID) && validEvidence(a.RuntimeAttemptID) && validEvidence(a.TurnID) &&
		validEvidence(a.ApprovalRef) && validEvidence(a.RiskRevision) &&
		validEvidence(resolved.DecisionID) && validEvidence(resolved.PlanID) && validEvidence(resolved.StepID) &&
		validEvidence(resolved.Capability.ID) && validEvidence(resolved.Capability.Version) && validEvidence(resolved.ResourceRef)
}
