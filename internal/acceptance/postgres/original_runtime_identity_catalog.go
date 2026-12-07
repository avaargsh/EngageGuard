package postgres

import (
	"context"
	"database/sql"
	"fmt"
)

// verifyOriginalIdentityCandidateCatalog attests the foreign-key and trigger
// bindings on the already schema-checked acceptance transaction. It reuses
// existing snapshot verification to pin the shared immutable trigger body.
// This is not yet a complete v20 catalog/role or concurrent DDL fence.
func verifyOriginalIdentityCandidateCatalog(ctx context.Context, tx *sql.Tx) error {
	if err := verifySnapshotCatalog(ctx, tx); err != nil {
		return err
	}
	if err := verifySnapshotReplicaCatalog(ctx, tx); err != nil {
		return err
	}
	for _, trigger := range []struct {
		name string
		bits int
	}{
		{"guard_original_identity_immutable_row", 27},
		{"guard_original_identity_immutable_truncate", 34},
	} {
		var valid bool
		err := tx.QueryRowContext(ctx, `
			SELECT EXISTS (
			    SELECT 1 FROM pg_catalog.pg_trigger t
			    WHERE t.tgrelid=pg_catalog.to_regclass('guard_original_runtime_identities')
			      AND t.tgname=$1 AND NOT t.tgisinternal
			      AND t.tgenabled='A' AND t.tgtype=$2
			      AND t.tgqual IS NULL AND t.tgattr::text=''
			      AND t.tgnargs=0 AND pg_catalog.octet_length(t.tgargs)=0
			      AND NOT t.tgdeferrable AND NOT t.tginitdeferred
			      AND t.tgfoid=pg_catalog.to_regprocedure('guard_reject_snapshot_mutation()')
			)`, trigger.name, trigger.bits).Scan(&valid)
		if err != nil || !valid {
			return fmt.Errorf("%w: original identity immutable trigger %s: %v", ErrSchemaDrift, trigger.name, err)
		}
	}
	for _, constraint := range []struct {
		name, kind, cols, ref, refCols string
	}{
		{"guard_original_runtime_identities_pkey", "p", "tenant_id,operation_id", "", ""},
		{"guard_original_identity_operation_fk", "f", "tenant_id,submission_key,submission_digest,operation_id", "guard_action_operations", "tenant_id,submission_key,submission_digest,operation_id"},
		{"guard_original_identity_snapshot_fk", "f", "tenant_id,operation_id", "guard_accepted_submission_snapshots", "tenant_id,operation_id"},
	} {
		var valid bool
		err := tx.QueryRowContext(ctx, `
			SELECT EXISTS (
			    SELECT 1 FROM pg_catalog.pg_constraint c
			    WHERE c.conrelid=pg_catalog.to_regclass('guard_original_runtime_identities')
			      AND c.conname=$1 AND c.contype::text=$2 AND c.convalidated
			      AND NOT c.condeferrable AND NOT c.condeferred
			      AND (
			          SELECT pg_catalog.string_agg(a.attname,',' ORDER BY k.ord)
			          FROM pg_catalog.unnest(c.conkey) WITH ORDINALITY k(attnum,ord)
			          JOIN pg_catalog.pg_attribute a ON a.attrelid=c.conrelid AND a.attnum=k.attnum
			      )=$3
			      AND ($2 <> 'f' OR (
			          c.confrelid=pg_catalog.to_regclass($4)
			          AND c.confupdtype='a' AND c.confdeltype='a' AND c.confmatchtype='s'
			          AND (
			              SELECT pg_catalog.string_agg(a.attname,',' ORDER BY k.ord)
			              FROM pg_catalog.unnest(c.confkey) WITH ORDINALITY k(attnum,ord)
			              JOIN pg_catalog.pg_attribute a ON a.attrelid=c.confrelid AND a.attnum=k.attnum
			          )=$5
			      ))
			)`, constraint.name, constraint.kind, constraint.cols, constraint.ref, constraint.refCols).Scan(&valid)
		if err != nil || !valid {
			return fmt.Errorf("%w: original identity binding %s: %v", ErrSchemaDrift, constraint.name, err)
		}
	}
	return verifyOriginalIdentityCandidateColumns(ctx, tx)
}
