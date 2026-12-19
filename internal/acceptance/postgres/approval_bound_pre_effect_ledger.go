package postgres

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/avaargsh/EngageGuard/internal/action"
	"github.com/avaargsh/EngageGuard/internal/approval"
	"github.com/avaargsh/EngageGuard/internal/issuer"
)

// ApprovalBoundPreEffectLedger is the strict, approval-aware ledger adapter
// for a resolved executor gate. It performs necessary observations only;
// neither a successful read nor a previously issued Permit authorizes an effect.
type ApprovalBoundPreEffectLedger struct {
	store *Store
}

func NewApprovalBoundPreEffectLedger(store *Store) (*ApprovalBoundPreEffectLedger, error) {
	if store == nil || store.db == nil || store.trustedSchema == "" {
		return nil, ErrPreEffectUnavailable
	}
	return &ApprovalBoundPreEffectLedger{store: store}, nil
}

func (l *ApprovalBoundPreEffectLedger) InspectResolvedPreEffectLedger(ctx context.Context, permitID, attemptID string, resolved action.ActionRequest) error {
	if l == nil || l.store == nil {
		return ErrPreEffectUnavailable
	}
	return l.store.inspectResolvedPreEffectLedger(ctx, permitID, attemptID, resolved, true, nil)
}

// InspectResolvedPreEffectAuthority is the strict resolved gate port. Compare
// the actual live observation with the claimed Permit and its immutable issue
// evidence on the same attested PostgreSQL snapshot as approval, intent and audit.
func (l *ApprovalBoundPreEffectLedger) InspectResolvedPreEffectAuthority(ctx context.Context, permitID, attemptID string, resolved action.ActionRequest, current issuer.Authorization) error {
	if l == nil || l.store == nil {
		return ErrPreEffectUnavailable
	}
	return l.store.inspectResolvedPreEffectLedger(ctx, permitID, attemptID, resolved, true, &current)
}

// The approval predicate joins only the immutable issuance reference, never a
// caller-supplied approval ID. Select the latest event before testing approval
// state, so an older APPROVED event cannot hide a committed revocation.
// This clause shares the Permit/Intent/Audit statement's snapshot and clock.
func (s *Store) approvalPreEffectClause(ctx context.Context, tx *sql.Tx) (string, error) {
	if err := approval.VerifyApprovalLedgerCatalog(ctx, tx, s.trustedSchema); err != nil {
		return "", fmt.Errorf("%w: approval catalog: %w", ErrPreEffectUnavailable, err)
	}
	// NewWithTrustedSchema and the catalog attestation constrain this identifier.
	table := `"` + s.trustedSchema + `".guard_approval_events`
	return `
	  AND EXISTS (
	    SELECT 1 FROM guard_permit_authority_evidence e
	    CROSS JOIN LATERAL (
	      SELECT a.operation_id, a.revision, a.snapshot
	      FROM ` + table + ` a
	      WHERE a.tenant_id=e.tenant_id AND a.approval_id=e.approval_ref
	      ORDER BY a.revision DESC LIMIT 1
	    ) current_approval
	    WHERE e.tenant_id=p.tenant_id AND e.operation_id=p.operation_id
	      AND e.permit_id=p.permit_id
	      AND current_approval.operation_id=p.operation_id::text
	      AND current_approval.revision=2
	      AND current_approval.snapshot->>'Status'='APPROVED'
	      AND current_approval.snapshot->'Binding'->>'TenantID'=p.tenant_id
	      AND current_approval.snapshot->'Binding'->>'OperationID'=p.operation_id::text
	      AND current_approval.snapshot->'Binding'->>'ActionHash'=p.action_hash
	      AND current_approval.snapshot->'Binding'->>'PolicyVersion'=p.policy_version
	      AND current_approval.snapshot->>'RevocationID'=''
	      AND current_approval.snapshot->>'RevokedBy'=''
	      AND (current_approval.snapshot->>'RevokedAt')::timestamptz='0001-01-01 00:00:00+00'::timestamptz
	      AND (current_approval.snapshot->>'DecidedAt')::timestamptz <= t.at
	      AND t.at < (current_approval.snapshot->>'ExpiresAt')::timestamptz
	      AND p.expires_at <= (current_approval.snapshot->>'ExpiresAt')::timestamptz
	  )`, nil
}
