package postgres

import (
	"context"
	"database/sql"
	"fmt"
)

// Pin the PG16 candidate's field layout and CHECK expressions. An unknown
// deparser result fails closed rather than weakening the contract.
func verifyOriginalIdentityCandidateColumns(ctx context.Context, tx *sql.Tx) error {
	var valid bool
	err := tx.QueryRowContext(ctx, `
		WITH expected(name, type_oid, has_default) AS (
		    VALUES ('tenant_id','text'::regtype,false),
		           ('operation_id','uuid'::regtype,false),
		           ('submission_key','text'::regtype,false),
		           ('submission_digest','text'::regtype,false),
		           ('identity_schema','text'::regtype,false),
		           ('subject_id','text'::regtype,false),
		           ('actor_id','text'::regtype,false),
		           ('workload_id','text'::regtype,false),
		           ('service_id','text'::regtype,false),
		           ('spiffe_id','text'::regtype,false),
		           ('trust_root_sha256','text'::regtype,false),
		           ('persisted_at','timestamptz'::regtype,true)
		), actual AS (
		    SELECT a.attname::text AS name, a.atttypid, a.atttypmod,
		           a.attnotnull, a.attidentity, a.attgenerated,
		           a.atthasdef, pg_catalog.pg_get_expr(d.adbin,d.adrelid) AS default_expr
		    FROM pg_catalog.pg_attribute a
		    LEFT JOIN pg_catalog.pg_attrdef d ON d.adrelid=a.attrelid AND d.adnum=a.attnum
		    WHERE a.attrelid=pg_catalog.to_regclass('guard_original_runtime_identities')
		      AND a.attnum>0 AND NOT a.attisdropped
		)
		SELECT count(*)=12 AND COALESCE(pg_catalog.bool_and(
		    e.name IS NOT NULL AND a.name IS NOT NULL
		    AND a.atttypid=e.type_oid AND a.atttypmod=-1
		    AND a.attnotnull AND a.attidentity='' AND a.attgenerated=''
		    AND a.atthasdef=e.has_default
		    AND CASE WHEN e.has_default THEN a.default_expr='now()'
		             ELSE a.default_expr IS NULL END
		),false)
		FROM expected e FULL JOIN actual a USING (name)
	`).Scan(&valid)
	if err != nil || !valid {
		return fmt.Errorf("%w: original identity column layout: %v", ErrSchemaDrift, err)
	}

	const identifier = "^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$"
	const spiffe = "^spiffe://[a-z0-9][a-z0-9.-]*/ns/[A-Za-z0-9][A-Za-z0-9_.-]{0,127}/sa/[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$"
	for _, check := range []struct {
		column, expression string
	}{
		{"identity_schema", "(identity_schema = 'guard.original-runtime-identity.v1'::text)"},
		{"subject_id", "(subject_id ~ '" + identifier + "'::text)"},
		{"actor_id", "(actor_id ~ '" + identifier + "'::text)"},
		{"workload_id", "(workload_id ~ '" + identifier + "'::text)"},
		{"service_id", "(service_id = 'agent-runtime'::text)"},
		{"spiffe_id", "((length(spiffe_id) <= 1024) AND (spiffe_id ~ '" + spiffe + "'::text))"},
		{"trust_root_sha256", "(trust_root_sha256 ~ '^[0-9a-f]{64}$'::text)"},
	} {
		err := tx.QueryRowContext(ctx, `
			SELECT EXISTS (
			    SELECT 1 FROM pg_catalog.pg_constraint c
			    JOIN pg_catalog.pg_attribute a ON a.attrelid=c.conrelid
			      AND c.conkey=ARRAY[a.attnum] AND a.attname=$1
			    WHERE c.conrelid=pg_catalog.to_regclass('guard_original_runtime_identities')
			      AND c.conname='guard_original_runtime_identities_' || $1 || '_check'
			      AND c.contype='c' AND c.convalidated
			      AND NOT c.condeferrable AND NOT c.condeferred
			      AND pg_catalog.pg_get_expr(c.conbin,c.conrelid)=$2
			)`, check.column, check.expression).Scan(&valid)
		if err != nil || !valid {
			return fmt.Errorf("%w: original identity CHECK %s: %v", ErrSchemaDrift, check.column, err)
		}
	}
	return nil
}
