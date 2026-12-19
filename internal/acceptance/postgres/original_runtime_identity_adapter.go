package postgres

import (
	"context"
	"database/sql"
)

// OriginalIdentityCandidateWriter is an opt-in internal adapter to the
// attested transaction. It is not an authentication mechanism and must only
// be called by a trusted in-process admission component. No server or
// migration registers this adapter automatically.
type OriginalIdentityCandidateWriter struct {
	store *Store
	fence originalIdentityWriterFence
}

func NewOriginalIdentityCandidateWriter(db *sql.DB, schema, writerRole, readerRole string) (*OriginalIdentityCandidateWriter, error) {
	store, err := NewWithTrustedSchema(db, schema)
	if err != nil {
		return nil, err
	}
	fence := originalIdentityWriterFence{writerRole: writerRole, readerRole: readerRole}
	if !fence.valid() {
		return nil, ErrOriginalIdentityRoleUnsafe
	}
	return &OriginalIdentityCandidateWriter{store: store, fence: fence}, nil
}

func (w *OriginalIdentityCandidateWriter) AcceptOriginalIdentity(ctx context.Context, identity OriginalRuntimeIdentity, key string, raw []byte) (Operation, bool, error) {
	if w == nil || w.store == nil {
		return Operation{}, false, ErrOriginalIdentityRoleUnsafe
	}
	return w.store.acceptWithAttestedOriginalIdentity(ctx, w.fence, identity, key, raw)
}

// OriginalIdentityCandidateReader is an explicit internal recovery adapter.
// The tenant scope must be trusted; this is not an authorization or RLS
// boundary. It has no write methods and does not register a listener.
type OriginalIdentityCandidateReader struct {
	store *Store
	fence originalIdentityWriterFence
}

func NewOriginalIdentityCandidateReader(db *sql.DB, schema, writerRole, readerRole string) (*OriginalIdentityCandidateReader, error) {
	store, err := NewWithTrustedSchema(db, schema)
	if err != nil {
		return nil, err
	}
	fence := originalIdentityWriterFence{writerRole: writerRole, readerRole: readerRole}
	if !fence.valid() {
		return nil, ErrOriginalIdentityRoleUnsafe
	}
	return &OriginalIdentityCandidateReader{store: store, fence: fence}, nil
}

func (r *OriginalIdentityCandidateReader) ReadOriginalIdentity(ctx context.Context, tenant, operation string) (AcceptedSubmission, OriginalRuntimeIdentity, error) {
	if r == nil || r.store == nil {
		return AcceptedSubmission{}, OriginalRuntimeIdentity{}, ErrOriginalIdentityRoleUnsafe
	}
	evidence, err := r.store.readAttestedOriginalIdentity(ctx, r.fence, tenant, operation)
	if err != nil {
		return AcceptedSubmission{}, OriginalRuntimeIdentity{}, err
	}
	return evidence.Submission, evidence.Identity, nil
}
