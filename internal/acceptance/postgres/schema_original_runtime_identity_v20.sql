-- Candidate v20 for #128. NOT registered by Migrate: the authenticated
-- admission writer, catalog attestation and reader-role checks are required
-- before activation. No historical identity backfill is permitted.
CREATE TABLE guard_original_runtime_identities (
    tenant_id TEXT NOT NULL,
    operation_id UUID NOT NULL,
    submission_key TEXT NOT NULL,
    submission_digest TEXT NOT NULL,
    identity_schema TEXT NOT NULL CHECK (identity_schema = 'guard.original-runtime-identity.v1'),
    subject_id TEXT NOT NULL CHECK (subject_id ~ '^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$'),
    actor_id TEXT NOT NULL CHECK (actor_id ~ '^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$'),
    workload_id TEXT NOT NULL CHECK (workload_id ~ '^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$'),
    service_id TEXT NOT NULL CHECK (service_id = 'agent-runtime'),
    spiffe_id TEXT NOT NULL CHECK (
        length(spiffe_id) <= 1024 AND
        spiffe_id ~ '^spiffe://[a-z0-9][a-z0-9.-]*/ns/[A-Za-z0-9][A-Za-z0-9_.-]{0,127}/sa/[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$'
    ),
    trust_root_sha256 TEXT NOT NULL CHECK (trust_root_sha256 ~ '^[0-9a-f]{64}$'),
    persisted_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT guard_original_runtime_identities_pkey
        PRIMARY KEY (tenant_id, operation_id),
    CONSTRAINT guard_original_identity_operation_fk
        FOREIGN KEY (tenant_id, submission_key, submission_digest, operation_id)
        REFERENCES guard_action_operations (tenant_id, submission_key, submission_digest, operation_id),
    CONSTRAINT guard_original_identity_snapshot_fk
        FOREIGN KEY (tenant_id, operation_id)
        REFERENCES guard_accepted_submission_snapshots (tenant_id, operation_id)
);

-- statement break
CREATE TRIGGER guard_original_identity_immutable_row
BEFORE UPDATE OR DELETE ON guard_original_runtime_identities
FOR EACH ROW EXECUTE FUNCTION guard_reject_snapshot_mutation();

-- statement break
CREATE TRIGGER guard_original_identity_immutable_truncate
BEFORE TRUNCATE ON guard_original_runtime_identities
FOR EACH STATEMENT EXECUTE FUNCTION guard_reject_snapshot_mutation();

-- statement break
ALTER TABLE guard_original_runtime_identities
    ENABLE ALWAYS TRIGGER guard_original_identity_immutable_row;

-- statement break
ALTER TABLE guard_original_runtime_identities
    ENABLE ALWAYS TRIGGER guard_original_identity_immutable_truncate;
