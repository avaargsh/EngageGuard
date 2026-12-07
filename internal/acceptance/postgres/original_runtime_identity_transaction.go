package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
)

var ErrOriginalIdentityConflict = errors.New("Guard original Runtime identity missing or conflicting")
var originalRootPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
var originalSPIFFEPattern = regexp.MustCompile(`^spiffe://[a-z0-9][a-z0-9.-]*/ns/[A-Za-z0-9][A-Za-z0-9_.-]{0,127}/sa/[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)

// OriginalRuntimeIdentity is an internal candidate storage contract, not
// authentication evidence on its own. Only a trusted in-process admission
// adapter may supply it; it is not an HTTP payload.
type OriginalRuntimeIdentity struct {
	SchemaVersion   string
	TenantID        string
	SubjectID       string
	ActorID         string
	WorkloadID      string
	ServiceID       string
	SPIFFEID        string
	TrustRootSHA256 string
}

type originalAdmissionIdentity = OriginalRuntimeIdentity

func (i OriginalRuntimeIdentity) valid() bool {
	return i.SchemaVersion == "guard.original-runtime-identity.v1" &&
		tenantIDPattern.MatchString(i.TenantID) && tenantIDPattern.MatchString(i.SubjectID) &&
		tenantIDPattern.MatchString(i.ActorID) && tenantIDPattern.MatchString(i.WorkloadID) &&
		i.ServiceID == "agent-runtime" && len(i.SPIFFEID) <= 1024 &&
		originalSPIFFEPattern.MatchString(i.SPIFFEID) && originalRootPattern.MatchString(i.TrustRootSHA256)
}

// acceptWithOriginalIdentity is the unrestricted schema-owner fixture path
// for isolated candidate DDL tests. Never wire it to an admission endpoint.
func (s *Store) acceptWithOriginalIdentity(ctx context.Context, identity originalAdmissionIdentity, key string, raw []byte) (Operation, bool, error) {
	if s == nil || s.trustedSchema == "" {
		return Operation{}, false, ErrSchemaDrift
	}
	if !identity.valid() {
		return Operation{}, false, ErrOriginalIdentityConflict
	}
	return s.accept(ctx, identity.TenantID, key, raw, &identity, nil)
}

// Check the candidate relation on the same physical transaction. This is
// relation identity and selected trigger/key checks, not full migration attestation.
func (s *Store) checkOriginalIdentityCandidate(ctx context.Context, tx *sql.Tx) error {
	var safe bool
	err := tx.QueryRowContext(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM pg_catalog.pg_class c
			JOIN pg_catalog.pg_class m ON m.oid=pg_catalog.to_regclass(
				pg_catalog.format('%I.guard_schema_migrations',$1::text))
			WHERE c.oid=pg_catalog.to_regclass(
				pg_catalog.format('%I.guard_original_runtime_identities',$1::text))
			  AND c.oid=pg_catalog.to_regclass('guard_original_runtime_identities')
			  AND c.relkind='r' AND c.relpersistence='p'
			  AND c.relowner=m.relowner
			  AND c.relnamespace=pg_catalog.to_regnamespace($1::text)
		)`, s.trustedSchema).Scan(&safe)
	if err != nil || !safe {
		return fmt.Errorf("%w: candidate original identity relation: %v", ErrSchemaDrift, err)
	}
	return verifyOriginalIdentityCandidateCatalog(ctx, tx)
}

func (s *Store) insertOriginalIdentityTx(ctx context.Context, tx *sql.Tx, op Operation, i originalAdmissionIdentity) error {
	if !i.valid() || i.TenantID != op.TenantID {
		return ErrOriginalIdentityConflict
	}
	_, err := tx.ExecContext(ctx, `
		INSERT INTO guard_original_runtime_identities
		    (tenant_id,operation_id,submission_key,submission_digest,identity_schema,
		     subject_id,actor_id,workload_id,service_id,spiffe_id,trust_root_sha256)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
	`, op.TenantID, op.OperationID, op.SubmissionKey, op.SubmissionDigest, i.SchemaVersion,
		i.SubjectID, i.ActorID, i.WorkloadID, i.ServiceID, i.SPIFFEID, i.TrustRootSHA256)
	if err != nil {
		return fmt.Errorf("persist original Runtime identity: %w", err)
	}
	return nil
}

func (s *Store) matchOriginalIdentityTx(ctx context.Context, tx *sql.Tx, op Operation, expected originalAdmissionIdentity) error {
	var actual originalAdmissionIdentity
	err := tx.QueryRowContext(ctx, `
		SELECT identity_schema,tenant_id,subject_id,actor_id,workload_id,
		       service_id,spiffe_id,trust_root_sha256
		FROM guard_original_runtime_identities
		WHERE tenant_id=$1 AND operation_id=$2 AND submission_key=$3 AND submission_digest=$4
	`, op.TenantID, op.OperationID, op.SubmissionKey, op.SubmissionDigest).Scan(
		&actual.SchemaVersion, &actual.TenantID, &actual.SubjectID, &actual.ActorID,
		&actual.WorkloadID, &actual.ServiceID, &actual.SPIFFEID, &actual.TrustRootSHA256)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrOriginalIdentityConflict
	}
	if err != nil {
		return fmt.Errorf("read original Runtime identity: %w", err)
	}
	if !actual.valid() || actual != expected {
		return ErrOriginalIdentityConflict
	}
	return nil
}
