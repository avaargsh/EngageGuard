package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

var ErrOriginalIdentityRoleUnsafe = errors.New("Guard original identity database roles unsafe")

// verifyOriginalIdentityRoleSeparationCandidate is a configuration audit of
// independently authenticated login pools, not a production writer/reader
// registration or a per-transaction privilege fence. Only the pinned Guard
// schema's table privileges are attested; other schemas, executable routines
// and concurrent grants require separate deployment controls.
func verifyOriginalIdentityRoleSeparationCandidate(ctx context.Context, writer, reader *sql.DB, schema, writerRole, readerRole string) error {
	if ctx == nil || ctx.Err() != nil || writer == nil || reader == nil || writer == reader ||
		writerRole == readerRole || !permitRoleName.MatchString(writerRole) ||
		!permitRoleName.MatchString(readerRole) || !trustedSchemaPattern.MatchString(schema) {
		return ErrOriginalIdentityRoleUnsafe
	}
	for _, role := range []struct {
		pool   *sql.DB
		name   string
		writer bool
	}{
		{writer, writerRole, true},
		{reader, readerRole, false},
	} {
		if err := verifyOriginalIdentityRoleCandidate(ctx, role.pool, schema, role.name, role.writer); err != nil {
			return err
		}
	}
	return verifyOriginalIdentityExplicitACLCandidate(ctx, writer, schema, writerRole, readerRole)
}

func verifyOriginalIdentityRoleCandidate(ctx context.Context, pool *sql.DB, schema, role string, writer bool) error {
	conn, err := pool.Conn(ctx)
	if err != nil {
		return fmt.Errorf("%w: acquire login session: %v", ErrOriginalIdentityRoleUnsafe, err)
	}
	defer conn.Close()
	return verifyOriginalIdentityRoleSessionCandidate(ctx, conn, schema, role, writer)
}

// Both *sql.Conn and *sql.Tx implement this interface; a strict acceptance
// call uses its actual transaction, not a separately borrowed pool session.
type originalIdentityQueryer interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func verifyOriginalIdentityRoleSessionCandidate(ctx context.Context, conn originalIdentityQueryer, schema, role string, writer bool) error {
	var safe bool
	err := conn.QueryRowContext(ctx, `
		SELECT session_user=$1::name AND current_user=$1::name
		  AND COALESCE((SELECT rolcanlogin AND NOT
		      (rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls)
		      FROM pg_catalog.pg_roles WHERE rolname=$1),false)
		  AND EXISTS (SELECT 1 FROM pg_catalog.pg_settings
		      WHERE name='search_path' AND setting=reset_val
		        AND pg_catalog.current_schema()=$2::name)
		  AND NOT pg_catalog.has_database_privilege($1::name,pg_catalog.current_database(),'TEMPORARY')
		  AND NOT pg_catalog.has_database_privilege($1::name,pg_catalog.current_database(),'CREATE')
		  AND pg_catalog.has_schema_privilege($1::name,$2::name,'USAGE')
		  AND NOT pg_catalog.has_schema_privilege($1::name,$2::name,'CREATE')
		  AND NOT EXISTS (
		      SELECT 1 FROM pg_catalog.pg_roles r
		      WHERE r.rolname<>$1::name
		        AND (pg_catalog.pg_has_role($1::name,r.rolname,'MEMBER')
		             OR (NOT r.rolsuper AND pg_catalog.pg_has_role(r.rolname,$1::name,'MEMBER')))
		  )
	`, role, schema).Scan(&safe)
	if err != nil || !safe {
		return fmt.Errorf("%w: login/schema/role capability check: %v", ErrOriginalIdentityRoleUnsafe, err)
	}

	// Require table-wide necessary rights, not merely one readable column.
	// Deny any column grant outside the intended matrix, including grant
	// options, and deny mutations of existing accepted evidence.
	err = conn.QueryRowContext(ctx, `
		WITH required(name, can_read, can_insert) AS (
		    VALUES ('guard_action_operations',true,$3::boolean),
		           ('guard_accepted_submission_snapshots',true,$3::boolean),
		           ('guard_original_runtime_identities',true,$3::boolean),
		           ('guard_schema_migrations',$3::boolean,false),
		           ('guard_outbox_events',false,$3::boolean)
		), actual AS (
		    SELECT c.oid,c.relname::text AS name
		    FROM pg_catalog.pg_class c
		    JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
		    WHERE n.nspname=$2 AND c.relkind IN ('r','p','v','m','f')
		)
		SELECT count(r.name)=5 AND COALESCE(pg_catalog.bool_and(
		    a.oid IS NOT NULL
		    AND CASE WHEN COALESCE(r.can_read,false)
		        THEN pg_catalog.has_table_privilege($1::name,a.oid,'SELECT')
		        ELSE NOT pg_catalog.has_any_column_privilege($1::name,a.oid,'SELECT') END
		    AND CASE WHEN COALESCE(r.can_insert,false)
		        THEN pg_catalog.has_table_privilege($1::name,a.oid,'INSERT')
		        ELSE NOT pg_catalog.has_any_column_privilege($1::name,a.oid,'INSERT') END
		    AND NOT pg_catalog.has_any_column_privilege($1::name,a.oid,'UPDATE')
		    AND NOT pg_catalog.has_any_column_privilege($1::name,a.oid,'REFERENCES')
		    AND NOT pg_catalog.has_any_column_privilege($1::name,a.oid,'SELECT WITH GRANT OPTION')
		    AND NOT pg_catalog.has_any_column_privilege($1::name,a.oid,'INSERT WITH GRANT OPTION')
		    AND NOT pg_catalog.has_table_privilege($1::name,a.oid,'DELETE')
		    AND NOT pg_catalog.has_table_privilege($1::name,a.oid,'TRUNCATE')
		    AND NOT pg_catalog.has_table_privilege($1::name,a.oid,'TRIGGER')
		),false)
		FROM required r FULL JOIN actual a USING (name)
	`, role, schema, writer).Scan(&safe)
	if err != nil || !safe || ctx.Err() != nil {
		return fmt.Errorf("%w: original identity table privilege matrix: %v", ErrOriginalIdentityRoleUnsafe, err)
	}
	return nil
}
