package approval

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
)

// MigrationSourceV19 exposes the canonical, schema-neutral bytes used by both
// the existing Guard migration checksum ledger and the catalog attestation.
func MigrationSourceV19() string { return approvalCatalogSource }

// ApplyMigrationV19 must be called only by the existing Guard migration
// transaction, under its migration advisory lock. No grants, approval decisions,
// Permit issuance or external effects are performed by this migration.
func ApplyMigrationV19(ctx context.Context, tx *sql.Tx, schema string, install bool) error {
	if ctx == nil || tx == nil || !schemaName.MatchString(schema) ||
		strings.HasPrefix(schema, "pg_") || schema == "information_schema" {
		return ErrInvalid
	}
	quoted := "\"" + schema + "\""
	if install {
		for _, statement := range strings.Split(approvalCatalogSource, "\n-- statement break\n") {
			if _, err := tx.ExecContext(ctx, strings.ReplaceAll(statement, "__SCHEMA__", quoted)); err != nil {
				return fmt.Errorf("install approval v19: %w", err)
			}
		}
	}
	return VerifyApprovalLedgerCatalog(ctx, tx, schema)
}

// VerifyApprovalLedgerCatalog attests the existing approval relation and its
// ownership in the caller's transaction. It grants no permission and cannot
// protect a later effect from concurrent privileged changes.
func VerifyApprovalLedgerCatalog(ctx context.Context, tx *sql.Tx, schema string) error {
	if ctx == nil || tx == nil || !schemaName.MatchString(schema) ||
		strings.HasPrefix(schema, "pg_") || schema == "information_schema" {
		return ErrInvalid
	}
	quoted := "\"" + schema + "\""
	if err := verifyApprovalCatalog(ctx, tx, schema, quoted+".guard_approval_events"); err != nil {
		return err
	}
	// The protected ledger must have the same owner as the pinned migration
	// ledger, rather than a separately writable lookalike.
	var ownerMatches bool
	err := tx.QueryRowContext(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM pg_catalog.pg_class a
			JOIN pg_catalog.pg_class m ON m.relowner=a.relowner AND m.relnamespace=a.relnamespace
			WHERE a.oid=pg_catalog.to_regclass($1)
			  AND m.oid=pg_catalog.to_regclass($2)
			  AND m.relkind='r' AND m.relpersistence='p'
		)
	`, quoted+".guard_approval_events", quoted+".guard_schema_migrations").Scan(&ownerMatches)
	if err != nil || !ownerMatches {
		return fmt.Errorf("%w: ledger ownership: %v", ErrApprovalCatalogDrift, err)
	}
	return nil
}
