package postgres

import (
	"context"
	"database/sql"
	"fmt"
)

// checkLegacyAdmissionAllowed is a one-way candidate cutover guard.
// A visible identity table OR a recorded v20+ migration disables legacy
// admission, including replay. A migration marker without the table is not
// a reason to fall back. The existing beginLedgerTx pins the ledger schema
// on this same transaction. This does not coordinate concurrent DDL or
// prevent older binaries from writing; activation requires a drained cutover.
func checkLegacyAdmissionAllowed(ctx context.Context, tx *sql.Tx) error {
	var fenced bool
	err := tx.QueryRowContext(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM guard_schema_migrations WHERE version >= 20
		) OR pg_catalog.to_regclass('guard_original_runtime_identities') IS NOT NULL
		  OR pg_catalog.to_regclass(pg_catalog.format(
		      '%I.guard_original_runtime_identities',pg_catalog.current_schema())) IS NOT NULL
	`).Scan(&fenced)
	if err != nil {
		return fmt.Errorf("%w: inspect original identity cutover: %v", ErrSchemaDrift, err)
	}
	if fenced {
		return ErrOriginalIdentityConflict
	}
	return nil
}
