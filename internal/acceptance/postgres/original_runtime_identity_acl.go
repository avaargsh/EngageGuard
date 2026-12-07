package postgres

import (
	"context"
	"database/sql"
	"fmt"
)

// Effective privilege checks on the two permitted roles cannot detect a
// redundant PUBLIC grant or a direct grant to an unrelated third role.
// Inspect explicit ACL entries on the identity ledger and its namespace.
// Other Guard tables have their own authorized consumers and are not subject
// to this identity-only allowlist. This remains a configuration audit.
func verifyOriginalIdentityExplicitACLCandidate(ctx context.Context, pool *sql.DB, schema, writer, reader string) error {
	var safe bool
	err := pool.QueryRowContext(ctx, `
		SELECT EXISTS (
		    SELECT 1 FROM pg_catalog.pg_class c
		    JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
		    WHERE n.nspname=$1 AND c.relname='guard_original_runtime_identities'
		      AND c.relkind='r' AND c.relpersistence='p'
		      AND pg_catalog.pg_get_userbyid(c.relowner) NOT IN ($2,$3)
		      AND pg_catalog.pg_get_userbyid(n.nspowner) NOT IN ($2,$3)
		      AND NOT EXISTS (
		          SELECT 1 FROM pg_catalog.aclexplode(n.nspacl) a
		          WHERE a.grantee=0
		      )
		      AND NOT EXISTS (
		          SELECT 1 FROM pg_catalog.aclexplode(c.relacl) a
		          WHERE a.grantee<>c.relowner
		            AND (a.grantee=0 OR pg_catalog.pg_get_userbyid(a.grantee) NOT IN ($2,$3))
		      )
		      AND NOT EXISTS (
		          SELECT 1 FROM pg_catalog.pg_attribute attr
		          CROSS JOIN LATERAL pg_catalog.aclexplode(attr.attacl) a
		          WHERE attr.attrelid=c.oid AND attr.attnum>0 AND NOT attr.attisdropped
		            AND a.grantee<>c.relowner
		            AND (a.grantee=0 OR pg_catalog.pg_get_userbyid(a.grantee) NOT IN ($2,$3))
		      )
		)
	`, schema, writer, reader).Scan(&safe)
	if err != nil || !safe || ctx.Err() != nil {
		return fmt.Errorf("%w: explicit original identity ACL/ownership: %v", ErrOriginalIdentityRoleUnsafe, err)
	}
	return nil
}
