package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// acceptedOriginalIdentity is recovery evidence, not authorization. The
// tenant selector must originate from trusted caller context. This is not
// RLS, live Runtime/Decision authority, or certificate revocation evidence.
type acceptedOriginalIdentity struct {
	Submission AcceptedSubmission
	Identity   originalAdmissionIdentity
}

// readAttestedOriginalIdentity uses the dedicated read-only LOGIN and binds
// operation, exact submission bytes and the original identity on one SQL
// transaction. No HTTP listener or ReviewActionSource is registered here.
func (s *Store) readAttestedOriginalIdentity(ctx context.Context, fence originalIdentityWriterFence, tenant, operation string) (acceptedOriginalIdentity, error) {
	var zero acceptedOriginalIdentity
	if s == nil || s.db == nil || s.trustedSchema == "" {
		return zero, ErrSchemaDrift
	}
	if ctx == nil || ctx.Err() != nil || !fence.valid() {
		return zero, ErrOriginalIdentityRoleUnsafe
	}
	if !tenantIDPattern.MatchString(tenant) || !acceptedSourceOperationIDPattern.MatchString(operation) {
		return zero, ErrSnapshotMissing
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted, ReadOnly: true})
	if err != nil {
		return zero, fmt.Errorf("begin original identity read: %w", err)
	}
	defer tx.Rollback()
	verify := func() error {
		if err := verifyOriginalIdentityRoleSessionCandidate(ctx, tx, s.trustedSchema, fence.readerRole, false); err != nil {
			return err
		}
		if err := verifyOriginalIdentityExplicitACLCandidate(ctx, tx, s.trustedSchema, fence.writerRole, fence.readerRole); err != nil {
			return err
		}
		// The reader is not granted SELECT on the migration ledger. Check
		// relation identity and ownership through pg_catalog, not its rows.
		var safe bool
		err := tx.QueryRowContext(ctx, `
			SELECT count(*)=4 AND COALESCE(pg_catalog.bool_and(
			    c.oid IS NOT NULL AND c.relkind='r' AND c.relpersistence='p'
			    AND c.relnamespace=pg_catalog.to_regnamespace($1::text)
			    AND m.oid IS NOT NULL AND c.relowner=m.relowner
			    AND pg_catalog.to_regclass(r.name)=c.oid
			),false)
			FROM (VALUES ('guard_schema_migrations'),('guard_action_operations'),
			             ('guard_accepted_submission_snapshots'),('guard_original_runtime_identities')) r(name)
			LEFT JOIN pg_catalog.pg_class c ON c.oid=pg_catalog.to_regclass(pg_catalog.format('%I.%I',$1::text,r.name))
			LEFT JOIN pg_catalog.pg_class m ON m.oid=pg_catalog.to_regclass(pg_catalog.format('%I.guard_schema_migrations',$1::text))
		`, s.trustedSchema).Scan(&safe)
		if err != nil || !safe {
			return fmt.Errorf("%w: original identity reader relation binding: %v", ErrSchemaDrift, err)
		}
		return verifyOriginalIdentityCandidateCatalog(ctx, tx)
	}
	if err := verify(); err != nil {
		return zero, err
	}
	var out acceptedOriginalIdentity
	op, identity := &out.Submission.Operation, &out.Identity
	op.TenantID, op.OperationID = tenant, operation
	identity.TenantID = tenant
	err = tx.QueryRowContext(ctx, `
		SELECT o.submission_key,o.submission_digest,o.status,s.submission_bytes,
		       i.identity_schema,i.subject_id,i.actor_id,i.workload_id,
		       i.service_id,i.spiffe_id,i.trust_root_sha256
		FROM guard_action_operations o
		JOIN guard_accepted_submission_snapshots s
		  ON s.tenant_id=o.tenant_id AND s.operation_id=o.operation_id
		 AND s.submission_key=o.submission_key AND s.submission_digest=o.submission_digest
		JOIN guard_original_runtime_identities i
		  ON i.tenant_id=o.tenant_id AND i.operation_id=o.operation_id
		 AND i.submission_key=o.submission_key AND i.submission_digest=o.submission_digest
		WHERE o.tenant_id=$1 AND o.operation_id=$2
	`, tenant, operation).Scan(&op.SubmissionKey, &op.SubmissionDigest, &op.Status, &out.Submission.Raw,
		&identity.SchemaVersion, &identity.SubjectID, &identity.ActorID, &identity.WorkloadID,
		&identity.ServiceID, &identity.SPIFFEID, &identity.TrustRootSHA256)
	if errors.Is(err, sql.ErrNoRows) {
		return zero, ErrSnapshotMissing
	}
	if err != nil {
		return zero, fmt.Errorf("read bound original identity: %w", err)
	}
	if op.Status != "ACCEPTED" || !identity.valid() {
		return zero, ErrSnapshotCorrupt
	}
	if err := verifyOriginalSubmission(out.Submission.Raw, op.SubmissionDigest); err != nil {
		return zero, err
	}
	if err := verify(); err != nil {
		return zero, err
	}
	if err := tx.Commit(); err != nil {
		return zero, fmt.Errorf("commit original identity read: %w", err)
	}
	if ctx.Err() != nil {
		return zero, ErrOriginalIdentityRoleUnsafe
	}
	return out, nil
}
