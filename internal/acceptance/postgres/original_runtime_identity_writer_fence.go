package postgres

import (
	"context"
	"database/sql"
)

// The role names come from trusted operator configuration, not submission
// fields. The reader name is an ACL allowlist selector; its own authenticated
// read transaction is a separate future gate.
type originalIdentityWriterFence struct {
	writerRole string
	readerRole string
}

func (f originalIdentityWriterFence) valid() bool {
	return f.writerRole != f.readerRole &&
		permitRoleName.MatchString(f.writerRole) &&
		permitRoleName.MatchString(f.readerRole)
}

func (f originalIdentityWriterFence) verify(ctx context.Context, tx *sql.Tx, schema string) error {
	if !f.valid() || ctx == nil || ctx.Err() != nil || tx == nil || !trustedSchemaPattern.MatchString(schema) {
		return ErrOriginalIdentityRoleUnsafe
	}
	if err := verifyOriginalIdentityRoleSessionCandidate(ctx, tx, schema, f.writerRole, true); err != nil {
		return err
	}
	return verifyOriginalIdentityExplicitACLCandidate(ctx, tx, schema, f.writerRole, f.readerRole)
}

// Strict internal candidate: attest the actual write transaction before any
// acceptance mutation and again before commit or replay return. This does
// not make DCL or DDL atomic with the transaction, authenticate the inbound
// HTTP caller, or register the unactivated v20 migration.
func (s *Store) acceptWithAttestedOriginalIdentity(ctx context.Context, fence originalIdentityWriterFence, identity originalAdmissionIdentity, key string, raw []byte) (Operation, bool, error) {
	if s == nil || s.trustedSchema == "" {
		return Operation{}, false, ErrSchemaDrift
	}
	if !fence.valid() {
		return Operation{}, false, ErrOriginalIdentityRoleUnsafe
	}
	if !identity.valid() {
		return Operation{}, false, ErrOriginalIdentityConflict
	}
	return s.accept(ctx, identity.TenantID, key, raw, &identity, &fence)
}
