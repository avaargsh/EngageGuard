package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/avaargsh/EngageGuard/internal/action"
	"github.com/avaargsh/EngageGuard/internal/issuer"
)

// ErrPreEffectBlocked means the local Guard ledger cannot support even a
// necessary pre-effect check. It does NOT mean the provider did not run.
var ErrPreEffectBlocked = errors.New("Guard pre-effect ledger does not support a protected side effect")

// preEffectUnavailableError is also understood by the executor gate without
// importing this PostgreSQL package or creating an import cycle.
type preEffectUnavailableError struct{}

func (preEffectUnavailableError) Error() string     { return "Guard pre-effect ledger source unavailable" }
func (preEffectUnavailableError) Unavailable() bool { return true }

// ErrPreEffectUnavailable means the required trusted DB snapshot could not
// be read. It is fail-closed and is NOT permission to retry an effect.
var ErrPreEffectUnavailable error = preEffectUnavailableError{}

// InspectPreEffectLedger validates source-owned Guard DB facts from ONE SQL
// snapshot and ONE sampled PostgreSQL clock instant. It returns nil only for
// an unexpired, unrevoked CLAIMED Permit with the exact DISPATCHING Intent
// and immutable pre-dispatch Audit.
//
// This is NOT an execution grant, Permit issuer or deployed Executor PEP.
// Callers still need mutually authenticated executor identity, fresh
// independent Run/Decision/ACP/approval/risk checks, and enforcement at the
// actual effect boundary. Never redispatch UNKNOWN based on this method.
func (s *Store) InspectPreEffectLedger(
	ctx context.Context, permitID, attemptID string, resolved action.WorkspaceWrite,
) error {
	if s == nil || s.db == nil || ctx == nil {
		return ErrPreEffectUnavailable
	}
	hash, err := action.Hash(resolved)
	if err != nil {
		return ErrPreEffectBlocked
	}
	return s.inspectPreEffectLedger(ctx, permitID, attemptID, permitClaimBinding{
		TenantID: resolved.TenantID, OperationID: resolved.OperationID,
		ActionHash: hash, ToolBindingDigest: resolved.ToolBindingDigest,
		Audience: resolved.Audience, PolicyVersion: resolved.PolicyVersion,
	}, false, nil)
}

// InspectResolvedPreEffectLedger rechecks the exact ActionRequest v1 claim
// against the same sampled ledger snapshot, including trusted issuance
// evidence. It is a necessary local observation, never a dispatch grant.
func (s *Store) InspectResolvedPreEffectLedger(
	ctx context.Context, permitID, attemptID string, resolved action.ActionRequest,
) error {
	return s.inspectResolvedPreEffectLedger(ctx, permitID, attemptID, resolved, false, nil)
}

func (s *Store) inspectResolvedPreEffectLedger(
	ctx context.Context, permitID, attemptID string, resolved action.ActionRequest, requireApproval bool, current *issuer.Authorization,
) error {
	if s == nil || s.db == nil || ctx == nil {
		return ErrPreEffectUnavailable
	}
	hash, err := action.ActionHash(resolved)
	if err != nil {
		return ErrPreEffectBlocked
	}
	if current != nil && !current.MatchesResolvedAction(resolved, time.Now()) {
		return ErrPreEffectBlocked
	}
	var sandboxAttempt string
	if resolved.Capability.ID == action.SandboxOCIStartCapability {
		binding, err := resolved.OCIStartBinding()
		if err != nil {
			return ErrPreEffectBlocked
		}
		sandboxAttempt = binding.RuntimeAttemptID
	}
	return s.inspectPreEffectLedger(ctx, permitID, attemptID, permitClaimBinding{
		TenantID: resolved.TenantID, OperationID: resolved.OperationID,
		RunID: resolved.RunID, RuntimeAttemptID: sandboxAttempt, DecisionID: resolved.DecisionID,
		PlanID: resolved.PlanID, PlanHash: resolved.PlanHash, StepID: resolved.StepID,
		CapabilityID: resolved.Capability.ID, CapabilityVersion: resolved.Capability.Version,
		CapabilityContractSHA256: resolved.Capability.ContractSHA256,
		ResourceRef:              resolved.ResourceRef,
		ActionHash:               hash, ToolBindingDigest: resolved.ToolBindingDigest,
		Audience: resolved.Audience, PolicyVersion: resolved.PolicyVersion,
		RequireActionRequestV1: true,
	}, requireApproval, current)
}

func (s *Store) inspectPreEffectLedger(
	ctx context.Context, permitID, attemptID string, binding permitClaimBinding, requireApproval bool, current *issuer.Authorization,
) error {
	if !validDispatchUUID(permitID) || !validDispatchUUID(attemptID) ||
		!validDispatchUUID(binding.OperationID) ||
		!tenantIDPattern.MatchString(binding.TenantID) {
		return ErrPreEffectBlocked
	}

	// Migrate attests one startup session, not every later pooled session.
	// beginLedgerTx checks the explicit operator-pinned schema and the OIDs
	// of all protected permanent relations on the SAME physical transaction
	// used for the read below. Any pg_temp shadow or search_path drift fails
	// closed before the query can observe a counterfeit ledger.
	tx, err := s.beginLedgerTx(ctx, true)
	if err != nil {
		return fmt.Errorf("%w: runtime Guard ledger identity: %w", ErrPreEffectUnavailable, err)
	}
	defer tx.Rollback()

	args := []any{binding.TenantID, binding.OperationID, permitID, attemptID,
		binding.ActionHash, binding.ToolBindingDigest, binding.Audience, binding.PolicyVersion}
	// The legacy path retains its historical query. For v1, attest the
	// trusted evidence schema and require the exact issuance row within
	// the very same SQL statement as Permit, Intent and Audit.
	authorityClause := ""
	if binding.RequireActionRequestV1 {
		if err := verifyPermitAuthorityEvidence(ctx, tx); err != nil {
			return fmt.Errorf("%w: trusted issuance evidence: %w", ErrPreEffectUnavailable, err)
		}
		authorityClause = `
		  AND EXISTS (
			  SELECT 1 FROM guard_permit_authority_evidence e
			  WHERE e.tenant_id=p.tenant_id AND e.operation_id=p.operation_id
			    AND e.permit_id=p.permit_id AND e.action_hash=p.action_hash
			    AND e.binding_digest=p.binding_digest AND e.audience=p.audience
			    AND e.policy_version=p.policy_version AND e.issued_by=p.issued_by
			    AND e.issued_at=p.issued_at AND e.expires_at=p.expires_at
			    AND e.run_id=$9 AND e.decision_id=$10 AND e.plan_id=$11
			    AND e.plan_hash=$12 AND e.step_id=$13 AND e.capability_id=$14
			    AND e.capability_version=$15 AND e.capability_contract_sha256=$16
			    AND e.resource_ref=$17
			    AND ($18::text='' OR e.runtime_attempt_id=$18)`
		if current != nil {
			// Compare the independently observed current authority to immutable
			// issuance evidence within the same statement and database clock.
			authorityClause += `
			    AND e.runtime_attempt_id=$19 AND e.turn_id=$20
			    AND e.approval_ref=$21 AND e.risk_revision=$22
			    AND t.at < $23::timestamptz`
		}
		authorityClause += `)`
		args = append(args, binding.RunID, binding.DecisionID, binding.PlanID,
			binding.PlanHash, binding.StepID, binding.CapabilityID,
			binding.CapabilityVersion, binding.CapabilityContractSHA256, binding.ResourceRef, binding.RuntimeAttemptID)
		if current != nil {
			args = append(args, current.RuntimeAttemptID, current.TurnID, current.ApprovalRef, current.RiskRevision, current.ValidUntil)
		}
	}

	approvalClause := ""
	if requireApproval {
		if !binding.RequireActionRequestV1 {
			return ErrPreEffectBlocked
		}
		approvalClause, err = s.approvalPreEffectClause(ctx, tx)
		if err != nil {
			return err
		}
	}

	var complete bool
	err = tx.QueryRowContext(ctx, `
		WITH sampled AS MATERIALIZED (SELECT clock_timestamp() AS at)
		SELECT EXISTS (
			SELECT 1
			FROM guard_permits p
			JOIN guard_operation_intents i
			  ON i.tenant_id=p.tenant_id
			  AND i.operation_id=p.operation_id
			  AND i.permit_id=p.permit_id
			CROSS JOIN sampled t
			WHERE p.tenant_id=$1 AND p.operation_id=$2::uuid
			  AND p.permit_id=$3::uuid AND i.attempt_id=$4::uuid
			  AND p.state='CLAIMED' AND i.state='DISPATCHING'
			  AND p.claimed_at IS NOT NULL
			  AND p.issued_at <= p.claimed_at AND p.claimed_at < p.expires_at
			  AND p.issued_at <= t.at AND t.at < p.expires_at
			  AND p.revoked_at IS NULL
			  AND NOT EXISTS (
				  SELECT 1 FROM guard_operation_unknown_events e
				  WHERE e.tenant_id=i.tenant_id AND e.attempt_id=i.attempt_id
			  )
			  AND p.action_hash=$5 AND i.action_hash=$5
			  AND p.binding_digest=$6 AND i.binding_digest=$6
			  AND p.audience=$7 AND p.policy_version=$8
			  AND EXISTS (
				  SELECT 1 FROM guard_execution_audit a
				  WHERE a.tenant_id=p.tenant_id
				    AND a.operation_id=p.operation_id
				    AND a.permit_id=p.permit_id
				    AND a.attempt_id=i.attempt_id
				    AND a.action_hash=p.action_hash
				    AND a.event_type='guard.operation.dispatching.v1'
			  )
		`+authorityClause+approvalClause+`
		)
	`, args...).
		Scan(&complete)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrPreEffectBlocked
		}
		return fmt.Errorf("%w: database snapshot read failed: %v", ErrPreEffectUnavailable, err)
	}
	if !complete {
		return ErrPreEffectBlocked
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("%w: finish Guard pre-effect ledger inspection: %v", ErrPreEffectUnavailable, err)
	}
	return nil
}
