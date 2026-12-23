package postgres

import (
	"context"
	"database/sql"
	"strings"
)

// InstallFreshLocalKnownReadProfile is an explicit non-production bootstrap.
// The operator must create a new guard_bound_ci_<digits> database and the
// guard_bound schema, both owned by an independent non-superuser role, and
// revoke PUBLIC temporary-table/schema privileges. It never installs an
// identity or success backfill into an existing ledger. Failure may leave an
// incomplete disposable schema; use a new database, not an implicit retry.
func InstallFreshLocalKnownReadProfile(ctx context.Context, db *sql.DB) (string, error) {
	if ctx == nil || db == nil || ctx.Err() != nil {
		return "", ErrKnownReadDenied
	}
	var fresh bool
	if err := db.QueryRowContext(ctx, `SELECT current_schema()='guard_bound' AND session_user=current_user
 AND inet_server_addr()='127.0.0.1'::inet AND current_database() ~ '^guard_bound_ci_[0-9]+$'
 AND EXISTS(SELECT 1 FROM pg_roles WHERE rolname=current_user AND rolcanlogin AND NOT (rolsuper OR rolcreaterole OR rolcreatedb OR rolbypassrls OR rolreplication))
 AND EXISTS(SELECT 1 FROM pg_database WHERE datname=current_database() AND datdba=(SELECT oid FROM pg_roles WHERE rolname=current_user)
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(datacl,acldefault('d',datdba))) WHERE grantee=0 AND privilege_type='TEMPORARY'))
 AND EXISTS(SELECT 1 FROM pg_namespace WHERE nspname='guard_bound' AND nspowner=(SELECT oid FROM pg_roles WHERE rolname=current_user)
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(nspacl,acldefault('n',nspowner))) WHERE grantee=0))
 AND NOT EXISTS(SELECT 1 FROM pg_class WHERE relnamespace=current_schema()::regnamespace)
 AND NOT EXISTS(SELECT 1 FROM pg_proc WHERE pronamespace=current_schema()::regnamespace)
 AND NOT EXISTS(SELECT 1 FROM pg_type WHERE typnamespace=current_schema()::regnamespace)`).Scan(&fresh); err != nil || !fresh {
		return "", ErrKnownReadDenied
	}
	if err := Migrate(ctx, db); err != nil {
		return "", err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	var isolated bool
	if err := tx.QueryRowContext(ctx, knownReadLocalOwnerSQL, "guard_bound").Scan(&isolated); err != nil || !isolated {
		return "", ErrKnownReadDenied
	}
	for _, stmt := range strings.Split(knownReadOriginalIdentityDDL, "-- statement break") {
		if strings.TrimSpace(stmt) != "" {
			if _, err := tx.ExecContext(ctx, stmt); err != nil {
				return "", err
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
	// The existing owner-only v21 installer validates v1-19 and physical
	// v20 catalog and records exact version 20/21 checksums atomically.
	return InstallKnownReadResultCandidate(ctx, db, "guard_bound")
}
