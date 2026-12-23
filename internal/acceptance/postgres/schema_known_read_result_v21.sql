-- Explicit isolated development profile after attested v19 + original-identity
-- candidate v20. Normal Migrate does not install this profile.
-- An acknowledged read is not a recovered UNKNOWN observation.
ALTER TABLE guard_operation_intents DROP CONSTRAINT guard_operation_intents_state_check;
ALTER TABLE guard_operation_intents ADD CONSTRAINT guard_operation_intents_state_check
    CHECK (state IN ('DISPATCHING','UNKNOWN','SUCCEEDED'));
-- statement break
CREATE TABLE guard_known_read_results (
    tenant_id TEXT NOT NULL,
    operation_id UUID NOT NULL,
    permit_id UUID NOT NULL,
    attempt_id UUID NOT NULL,
    action_hash TEXT NOT NULL CHECK (action_hash ~ '^[0-9a-f]{64}$'),
    provider_id TEXT NOT NULL CHECK (length(provider_id) BETWEEN 1 AND 256),
    idempotency_key TEXT NOT NULL CHECK (length(idempotency_key) BETWEEN 1 AND 256),
    receipt_id TEXT NOT NULL CHECK (length(receipt_id) BETWEEN 1 AND 256),
    evidence_digest TEXT NOT NULL CHECK (evidence_digest ~ '^[0-9a-f]{64}$'),
    evidence_bytes BYTEA NOT NULL CHECK (octet_length(evidence_bytes) BETWEEN 1 AND 262144),
    verifier_id TEXT NOT NULL CHECK (length(verifier_id) BETWEEN 1 AND 512),
    observed_at TIMESTAMPTZ NOT NULL CHECK (isfinite(observed_at)),
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT guard_known_read_results_pk PRIMARY KEY (tenant_id,attempt_id),
    CONSTRAINT guard_known_read_original_identity_fk FOREIGN KEY (tenant_id,operation_id)
       REFERENCES guard_original_runtime_identities (tenant_id,operation_id) ON DELETE RESTRICT,
    CONSTRAINT guard_known_read_exact_attempt_fk FOREIGN KEY
       (tenant_id,operation_id,permit_id,attempt_id,action_hash)
       REFERENCES guard_operation_intents (tenant_id,operation_id,permit_id,attempt_id,action_hash)
       ON DELETE RESTRICT
);
-- statement break
-- The old causal function still governs ordinary DISPATCHING and UNKNOWN
-- claims, and every UNKNOWN journal insert. It cannot authorize success.
DROP TRIGGER guard_intent_unknown_commit_v15 ON guard_operation_intents;
CREATE CONSTRAINT TRIGGER guard_intent_unknown_commit_v15
AFTER INSERT OR UPDATE ON guard_operation_intents
DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
WHEN (NEW.state <> 'SUCCEEDED') EXECUTE FUNCTION guard_unknown_causal_commit_v15();
ALTER TABLE guard_operation_intents ENABLE ALWAYS TRIGGER guard_intent_unknown_commit_v15;
-- statement break
CREATE FUNCTION guard_known_read_insert_v21() RETURNS trigger
LANGUAGE plpgsql AS $guard$
BEGIN
    PERFORM 1 FROM guard_operation_intents i
    JOIN guard_permits p USING (tenant_id,operation_id,permit_id,action_hash)
    JOIN guard_permit_authority_evidence e USING (tenant_id,operation_id,permit_id,action_hash)
    JOIN guard_execution_audit a USING (tenant_id,operation_id,permit_id,attempt_id,action_hash)
    WHERE i.tenant_id=NEW.tenant_id AND i.operation_id=NEW.operation_id
      AND i.permit_id=NEW.permit_id AND i.attempt_id=NEW.attempt_id AND i.action_hash=NEW.action_hash
      AND i.state='DISPATCHING' AND p.state='CLAIMED'
      AND p.claimed_at <= NEW.observed_at AND NEW.observed_at < p.expires_at
      AND NEW.observed_at <= clock_timestamp() AND p.revoked_at IS NULL
      AND e.capability_id='sre.metrics.read' AND e.capability_version='1.0.0'
      AND a.event_type='guard.operation.dispatching.v1'
      AND NOT EXISTS (SELECT 1 FROM guard_operation_unknown_events u
         WHERE u.tenant_id=i.tenant_id AND u.attempt_id=i.attempt_id)
    FOR UPDATE OF i;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'known read result requires exact committed metrics dispatch without uncertainty'
            USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END;
$guard$;
-- statement break
CREATE FUNCTION guard_known_read_commit_v21() RETURNS trigger
LANGUAGE plpgsql AS $guard$
BEGIN
    IF NOT EXISTS (
       SELECT 1 FROM guard_operation_intents i
       JOIN guard_known_read_results r USING (tenant_id,operation_id,permit_id,attempt_id,action_hash)
       WHERE i.tenant_id=NEW.tenant_id AND i.attempt_id=NEW.attempt_id
         AND i.state='SUCCEEDED'
         AND NOT EXISTS (SELECT 1 FROM guard_operation_unknown_events u
            WHERE u.tenant_id=i.tenant_id AND u.attempt_id=i.attempt_id)
    ) THEN
        RAISE EXCEPTION 'known read result and success must commit together' USING ERRCODE='23514';
    END IF;
    RETURN NULL;
END;
$guard$;
-- statement break
CREATE FUNCTION guard_known_read_terminal_v21() RETURNS trigger
LANGUAGE plpgsql AS $guard$
BEGIN
    IF OLD.state='SUCCEEDED' OR (OLD.state='UNKNOWN' AND NEW.state='SUCCEEDED') THEN
        RAISE EXCEPTION 'terminal or uncertain intent cannot become a new success' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END;
$guard$;
-- statement break
CREATE TRIGGER guard_known_read_insert_v21 BEFORE INSERT ON guard_known_read_results
FOR EACH ROW EXECUTE FUNCTION guard_known_read_insert_v21();
CREATE CONSTRAINT TRIGGER guard_known_read_commit_v21 AFTER INSERT ON guard_known_read_results
DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION guard_known_read_commit_v21();
CREATE CONSTRAINT TRIGGER guard_intent_success_commit_v21 AFTER INSERT OR UPDATE ON guard_operation_intents
DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.state='SUCCEEDED')
EXECUTE FUNCTION guard_known_read_commit_v21();
CREATE TRIGGER guard_intent_success_terminal_v21 BEFORE UPDATE ON guard_operation_intents
FOR EACH ROW EXECUTE FUNCTION guard_known_read_terminal_v21();
CREATE TRIGGER guard_known_read_immutable_row BEFORE UPDATE OR DELETE ON guard_known_read_results
FOR EACH ROW EXECUTE FUNCTION guard_reject_snapshot_mutation();
CREATE TRIGGER guard_known_read_immutable_truncate BEFORE TRUNCATE ON guard_known_read_results
FOR EACH STATEMENT EXECUTE FUNCTION guard_reject_snapshot_mutation();
ALTER TABLE guard_known_read_results ENABLE ALWAYS TRIGGER guard_known_read_insert_v21;
ALTER TABLE guard_known_read_results ENABLE ALWAYS TRIGGER guard_known_read_commit_v21;
ALTER TABLE guard_known_read_results ENABLE ALWAYS TRIGGER guard_known_read_immutable_row;
ALTER TABLE guard_known_read_results ENABLE ALWAYS TRIGGER guard_known_read_immutable_truncate;
ALTER TABLE guard_operation_intents ENABLE ALWAYS TRIGGER guard_intent_success_commit_v21;
ALTER TABLE guard_operation_intents ENABLE ALWAYS TRIGGER guard_intent_success_terminal_v21;
