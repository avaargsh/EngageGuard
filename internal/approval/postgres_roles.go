package approval

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

var ErrApprovalRoleUnsafe = errors.New("approval ledger database role separation unsafe")

var approvalRoleIdentifier = regexp.MustCompile("^[a-z][a-z0-9_]{0,62}$")

// VerifyApprovalRoleSeparation is a read-only, necessary configuration audit
// for the pinned ledger relation. It is not a tenant authorization mechanism,
// a migration attestation, or protection against subsequent administrator DDL.
// A service must also independently establish its session identity and grants
// on other authority tables before it can perform any protected operation.
func VerifyApprovalRoleSeparation(ctx context.Context, db *sql.DB, schema, writer, reader string) error {
	fail := func(reason string, err error) error {
		if err != nil {
			return fmt.Errorf("%w: %s: %v", ErrApprovalRoleUnsafe, reason, err)
		}
		return fmt.Errorf("%w: %s", ErrApprovalRoleUnsafe, reason)
	}
	if ctx == nil || db == nil || writer == reader || !approvalRoleIdentifier.MatchString(schema) ||
		!approvalRoleIdentifier.MatchString(writer) || !approvalRoleIdentifier.MatchString(reader) ||
		strings.HasPrefix(schema, "pg_") || schema == "information_schema" {
		return fail("invalid schema or role identifiers", nil)
	}
	conn, err := db.Conn(ctx)
	if err != nil {
		return fail("acquire audit connection", err)
	}
	defer conn.Close()
	tx, err := conn.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return fail("begin consistent role audit", err)
	}
	defer tx.Rollback()
	var relation, namespace int64
	var ownersDistinct bool
	err = tx.QueryRowContext(ctx, `
		SELECT c.oid::bigint, n.oid::bigint,
		       pg_catalog.pg_get_userbyid(c.relowner) NOT IN ($2,$3)
		       AND pg_catalog.pg_get_userbyid(n.nspowner) NOT IN ($2,$3)
		FROM pg_catalog.pg_class c
		JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
		WHERE n.nspname=$1 AND c.relname='guard_approval_events'
		  AND c.relkind='r' AND c.relpersistence='p'
	`, schema, writer, reader).Scan(&relation, &namespace, &ownersDistinct)
	if err != nil || !ownersDistinct {
		return fail("permanent pinned ledger or separate ownership missing", err)
	}
	// PUBLIC has no role OID suitable for has_table_privilege(role,...).
	// Inspect explicit ACL entries, including column-level grants. Otherwise
	// a PUBLIC SELECT could be invisible to checks of two allowed readers.
	var publicGrant bool
	err = tx.QueryRowContext(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM pg_catalog.pg_namespace n
			CROSS JOIN LATERAL pg_catalog.aclexplode(n.nspacl) a
			WHERE n.oid=$1::oid AND a.grantee=0
			UNION ALL
			SELECT 1 FROM pg_catalog.pg_class c
			CROSS JOIN LATERAL pg_catalog.aclexplode(c.relacl) a
			WHERE c.oid=$2::oid AND a.grantee=0
			UNION ALL
			SELECT 1 FROM pg_catalog.pg_attribute c
			CROSS JOIN LATERAL pg_catalog.aclexplode(c.attacl) a
			WHERE c.attrelid=$2::oid AND c.attnum>0 AND NOT c.attisdropped AND a.grantee=0
		)
	`, namespace, relation).Scan(&publicGrant)
	if err != nil || publicGrant {
		return fail("unexpected PUBLIC schema, ledger or column grant", err)
	}
	for _, role := range []string{writer, reader} {
		var roleSafe, membershipSafe bool
		err = tx.QueryRowContext(ctx, `
			SELECT NOT (r.rolsuper OR r.rolcreaterole OR r.rolreplication OR r.rolbypassrls OR r.rolcreatedb),
			       NOT EXISTS (
			         SELECT 1 FROM pg_catalog.pg_roles other
			         WHERE other.oid<>r.oid AND (
			           pg_catalog.pg_has_role(r.oid,other.oid,'MEMBER')
			           OR (NOT other.rolsuper AND pg_catalog.pg_has_role(other.oid,r.oid,'MEMBER'))
			         )
			       )
			FROM pg_catalog.pg_roles r WHERE r.rolname=$1
		`, role).Scan(&roleSafe, &membershipSafe)
		if err != nil || !roleSafe || !membershipSafe {
			return fail("privileged or non-isolated role "+role, err)
		}
		var usage, create, selectAll, insertAll, insertAny, updateAny, referencesAny bool
		var deleteAll, truncateAll, triggerAll, selectGrant, insertGrant bool
		err = tx.QueryRowContext(ctx, `
			SELECT pg_catalog.has_schema_privilege($1::name,$2::oid,'USAGE'),
			       pg_catalog.has_schema_privilege($1::name,$2::oid,'CREATE'),
			       pg_catalog.has_table_privilege($1::name,$3::oid,'SELECT'),
			       pg_catalog.has_table_privilege($1::name,$3::oid,'INSERT'),
			       pg_catalog.has_any_column_privilege($1::name,$3::oid,'INSERT'),
			       pg_catalog.has_any_column_privilege($1::name,$3::oid,'UPDATE'),
			       pg_catalog.has_any_column_privilege($1::name,$3::oid,'REFERENCES'),
			       pg_catalog.has_table_privilege($1::name,$3::oid,'DELETE'),
			       pg_catalog.has_table_privilege($1::name,$3::oid,'TRUNCATE'),
			       pg_catalog.has_table_privilege($1::name,$3::oid,'TRIGGER'),
			       pg_catalog.has_any_column_privilege($1::name,$3::oid,'SELECT WITH GRANT OPTION'),
			       pg_catalog.has_any_column_privilege($1::name,$3::oid,'INSERT WITH GRANT OPTION')
		`, role, namespace, relation).Scan(&usage, &create, &selectAll, &insertAll, &insertAny, &updateAny, &referencesAny, &deleteAll, &truncateAll, &triggerAll, &selectGrant, &insertGrant)
		if err != nil || !usage || create || !selectAll || insertAll != (role == writer) ||
			insertAny != (role == writer) || updateAny || referencesAny || deleteAll ||
			truncateAll || triggerAll || selectGrant || insertGrant {
			return fail("unexpected effective ledger privileges for "+role, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fail("complete role audit", err)
	}
	return nil
}
