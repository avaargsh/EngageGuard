package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/avaargsh/EngageGuard/internal/action"
	"github.com/avaargsh/EngageGuard/internal/issuer"
	"github.com/avaargsh/EngageGuard/internal/provider"
)

//go:embed schema_known_read_result_v21.sql
var knownReadProfileDDL string

//go:embed schema_original_runtime_identity_v20.sql
var knownReadOriginalIdentityDDL string

var ErrKnownReadDenied = errors.New("Guard known read result denied or unavailable")
var ErrKnownReadConflict = errors.New("Guard known read result conflicts with durable dispatch")

// InstallKnownReadResultCandidate is an explicit, owner-only local development
// cutover, not a default migration. No historical identity or success backfill.
// The returned catalog pin must be supplied to the independently provisioned
// restricted writer. The existing default Migrate rejects the newer profile.
func InstallKnownReadResultCandidate(ctx context.Context, db *sql.DB, schema string) (string, error) {
	if db == nil || ctx == nil || !trustedSchemaPattern.MatchString(schema) {
		return "", ErrKnownReadDenied
	}
	// Migrate can run only in an explicitly isolated database. Check before
	// any DDL, and recheck the same session used for the candidate cutover.
	var isolated bool
	if err := db.QueryRowContext(ctx, knownReadLocalOwnerSQL, schema).Scan(&isolated); err != nil || !isolated {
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
	if err = tx.QueryRowContext(ctx, knownReadLocalOwnerSQL, schema).Scan(&isolated); err != nil || !isolated {
		return "", ErrKnownReadDenied
	}
	if err = verifyOriginalIdentityCandidateCatalog(ctx, tx); err != nil {
		return "", err
	}
	if err = verifyUnknownCausalFence(ctx, tx); err != nil {
		return "", err
	}
	if err = verifyProviderObservationCatalog(ctx, tx); err != nil {
		return "", err
	}
	if err = verifyPermitAuthorityEvidence(ctx, tx); err != nil {
		return "", err
	}
	for _, stmt := range strings.Split(knownReadProfileDDL, "-- statement break") {
		if strings.TrimSpace(stmt) != "" {
			if _, err = tx.ExecContext(ctx, stmt); err != nil {
				return "", fmt.Errorf("install local known-read v21: %w", err)
			}
		}
	}
	for i, source := range []string{knownReadOriginalIdentityDDL, knownReadProfileDDL} {
		if _, err = tx.ExecContext(ctx, "INSERT INTO guard_schema_migrations(version,checksum) VALUES($1,$2)", 20+i, fmt.Sprintf("%x", sha256.Sum256([]byte(source)))); err != nil {
			return "", err
		}
	}
	pin, err := knownReadCatalogPin(ctx, tx)
	if err != nil {
		return "", err
	}
	if err = tx.Commit(); err != nil {
		return "", err
	}
	return pin, nil
}

const knownReadLocalOwnerSQL = `
SELECT current_schema()=$1 AND session_user=current_user
AND inet_server_addr()='127.0.0.1'::inet
AND ((current_database() ~ '^guard_bound_ci_[0-9]+$' AND $1='guard_bound')
 OR (current_database()='guard_ci' AND $1 ~ '^guard_accept_[0-9]+$'))
AND EXISTS(SELECT 1 FROM pg_namespace n WHERE n.nspname=$1 AND n.nspowner=(SELECT oid FROM pg_roles WHERE rolname=current_user))`

// The owner pins the exact resulting catalog (including relation and schema
// OIDs, columns, constraints, active triggers, and their executable bodies).
// A later worker never derives its configured pin from its own database.
func knownReadCatalogPin(ctx context.Context, tx *sql.Tx) (string, error) {
	var raw string
	var intact bool
	err := tx.QueryRowContext(ctx, `
WITH relatives AS (
 SELECT c.oid,c.relname,c.relnamespace,c.relowner,c.relkind,c.relpersistence,c.relrowsecurity,c.relforcerowsecurity
 FROM pg_class c WHERE c.oid IN (to_regclass('guard_known_read_results'),to_regclass('guard_operation_intents'),to_regclass('guard_operation_unknown_events'),to_regclass('guard_schema_migrations'),to_regclass('guard_permits'),to_regclass('guard_permit_authority_evidence'),to_regclass('guard_original_runtime_identities'),to_regclass('guard_execution_audit'))
), catalog AS (
 SELECT 'relation' kind, oid::text key, to_jsonb(r)::text value FROM relatives r
 UNION ALL SELECT 'column',a.attrelid::text||':'||a.attnum, jsonb_build_array(a.attname,a.atttypid,a.attnotnull,a.attisdropped,pg_get_expr(d.adbin,d.adrelid))::text
 FROM pg_attribute a JOIN relatives r ON r.oid=a.attrelid LEFT JOIN pg_attrdef d ON d.adrelid=a.attrelid AND d.adnum=a.attnum WHERE a.attnum>0
 UNION ALL SELECT 'constraint',c.oid::text,jsonb_build_array(c.conname,c.convalidated,c.condeferrable,c.condeferred,pg_get_constraintdef(c.oid))::text
 FROM pg_constraint c JOIN relatives r ON r.oid=c.conrelid
 UNION ALL SELECT 'trigger',t.oid::text,jsonb_build_array(t.tgenabled,t.tgtype,t.tgdeferrable,t.tginitdeferred,pg_get_triggerdef(t.oid),pg_get_functiondef(t.tgfoid))::text
 FROM pg_trigger t JOIN relatives r ON r.oid=t.tgrelid WHERE NOT t.tgisinternal
 UNION ALL SELECT 'index',i.indexrelid::text,jsonb_build_array(i.indisvalid,i.indisready,i.indislive,pg_get_indexdef(i.indexrelid))::text
 FROM pg_index i JOIN relatives r ON r.oid=i.indrelid
)
SELECT COALESCE((SELECT jsonb_agg(jsonb_build_array(kind,key,value) ORDER BY kind,key)::text FROM catalog),''),
 (SELECT count(*)=8 AND bool_and(relkind='r' AND relpersistence='p' AND relnamespace=current_schema()::regnamespace
 AND relowner=(SELECT relowner FROM relatives WHERE relname='guard_schema_migrations')) FROM relatives)
 AND (SELECT count(*)=21 AND min(version)=1 AND max(version)=21 FROM guard_schema_migrations)
 AND EXISTS(SELECT 1 FROM guard_schema_migrations WHERE version=20 AND checksum=$1)
 AND EXISTS(SELECT 1 FROM guard_schema_migrations WHERE version=21 AND checksum=$2)
`, fmt.Sprintf("%x", sha256.Sum256([]byte(knownReadOriginalIdentityDDL))), fmt.Sprintf("%x", sha256.Sum256([]byte(knownReadProfileDDL)))).Scan(&raw, &intact)
	if err != nil || !intact || raw == "" {
		return "", fmt.Errorf("%w: local known read catalog: %v", ErrSchemaDrift, err)
	}
	return fmt.Sprintf("%x", sha256.Sum256([]byte(raw))), nil
}

type KnownReadResult struct {
	Attempt                               provider.Attempt
	ReceiptID, EvidenceDigest, VerifierID string
	Evidence                              []byte
	ObservedAt, RecordedAt                time.Time
}

// KnownReadResultStore persists already acknowledged and independently
// authenticated local read evidence; it never dispatches or authorizes a
// provider. The verifier is supplied by trusted process configuration.
type KnownReadResultStore struct {
	store     *Store
	role, pin string
	verifier  provider.IdentifiedEvidenceVerifier
}

func NewKnownReadResultStore(store *Store, role, pin string, verifier provider.IdentifiedEvidenceVerifier) (*KnownReadResultStore, error) {
	if store == nil || store.db == nil || store.trustedSchema == "" || !permitRoleName.MatchString(role) || len(pin) != 64 || verifier == nil {
		return nil, ErrKnownReadDenied
	}
	return &KnownReadResultStore{store: store, role: role, pin: pin, verifier: verifier}, nil
}

func (s *KnownReadResultStore) begin(ctx context.Context) (*sql.Tx, error) {
	if s == nil || s.store == nil || ctx == nil {
		return nil, ErrKnownReadDenied
	}
	tx, err := s.store.beginLedgerTx(ctx, true)
	if err != nil {
		return nil, err
	}
	deny := func(e error) (*sql.Tx, error) { _ = tx.Rollback(); return nil, e }
	var safe bool
	err = tx.QueryRowContext(ctx, `
SELECT session_user=$1 AND current_user=$1 AND inet_server_addr()='127.0.0.1'::inet
AND ((current_database() ~ '^guard_bound_ci_[0-9]+$' AND current_schema()='guard_bound')
 OR (current_database()='guard_ci' AND current_schema() ~ '^guard_accept_[0-9]+$'))
AND EXISTS(SELECT 1 FROM pg_roles WHERE rolname=$1 AND NOT(rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls))
AND NOT EXISTS(SELECT 1 FROM pg_roles r WHERE r.rolname<>$1 AND pg_has_role($1::name,r.oid,'MEMBER'))
AND NOT has_schema_privilege($1,current_schema(),'CREATE')
AND has_table_privilege($1,'guard_known_read_results','SELECT') AND has_table_privilege($1,'guard_known_read_results','INSERT')
AND NOT has_table_privilege($1,'guard_known_read_results','UPDATE,DELETE,TRUNCATE,TRIGGER,REFERENCES')
AND NOT has_any_column_privilege($1,'guard_known_read_results','UPDATE,REFERENCES')
AND has_column_privilege($1,'guard_operation_intents','state','UPDATE')
AND NOT has_table_privilege($1,'guard_operation_intents','INSERT,DELETE,TRUNCATE,TRIGGER')
AND NOT EXISTS(SELECT 1 FROM pg_attribute a WHERE a.attrelid=to_regclass('guard_operation_intents') AND a.attnum>0 AND NOT a.attisdropped AND a.attname<>'state'
 AND has_column_privilege($1,a.attrelid,a.attnum,'UPDATE'))
AND NOT has_table_privilege($1,'guard_permits','INSERT,UPDATE,DELETE,TRUNCATE')
AND NOT has_table_privilege($1,'guard_permit_authority_evidence','INSERT,UPDATE,DELETE,TRUNCATE')
AND NOT has_table_privilege($1,'guard_execution_audit','INSERT,UPDATE,DELETE,TRUNCATE')
AND NOT has_table_privilege($1,'guard_operation_unknown_events','INSERT,UPDATE,DELETE,TRUNCATE')
AND NOT has_any_column_privilege($1,'guard_original_runtime_identities','SELECT,INSERT,UPDATE,REFERENCES')
AND NOT EXISTS (SELECT 1 FROM unnest(ARRAY['guard_permits','guard_permit_authority_evidence','guard_execution_audit','guard_original_runtime_identities','guard_operation_unknown_events']) AS t(name) WHERE has_any_column_privilege($1,t.name,'INSERT,UPDATE,REFERENCES'))
`, s.role).Scan(&safe)
	if err != nil || !safe {
		return deny(fmt.Errorf("%w: local result role: %v", ErrKnownReadDenied, err))
	}
	pin, err := knownReadCatalogPin(ctx, tx)
	if err != nil || pin != s.pin {
		return deny(ErrSchemaDrift)
	}
	return tx, nil
}

func lockKnownReadAttempt(ctx context.Context, tx *sql.Tx, a provider.Attempt) (string, error) {
	var state string
	err := tx.QueryRowContext(ctx, `
SELECT i.state FROM guard_operation_intents i
JOIN guard_permits p USING(tenant_id,operation_id,permit_id,action_hash)
JOIN guard_permit_authority_evidence e USING(tenant_id,operation_id,permit_id,action_hash)
JOIN guard_execution_audit audit USING(tenant_id,operation_id,permit_id,attempt_id,action_hash)
WHERE i.tenant_id=$1 AND i.operation_id=$2::uuid AND i.permit_id=$3::uuid AND i.attempt_id=$4::uuid AND i.action_hash=$5
AND p.state='CLAIMED' AND e.capability_id='sre.metrics.read' AND e.capability_version='1.0.0'
AND audit.event_type='guard.operation.dispatching.v1'
AND NOT EXISTS(SELECT 1 FROM guard_operation_unknown_events u WHERE u.tenant_id=i.tenant_id AND u.attempt_id=i.attempt_id)
AND (i.state='SUCCEEDED' OR (i.state='DISPATCHING' AND p.revoked_at IS NULL AND clock_timestamp()<p.expires_at))
FOR UPDATE OF i
`, a.TenantID, a.OperationID, a.PermitID, a.AttemptID, a.ActionHash).Scan(&state)
	if err != nil {
		return "", fmt.Errorf("%w: exact known read attempt: %v", ErrKnownReadDenied, err)
	}
	return state, nil
}

// Complete reads a receipt from the provider's read-only receipt inspector,
// validates with the configured trust policy, then commits the immutable
// result and SUCCEEDED together. No positive result can rewrite UNKNOWN.
func (s *KnownReadResultStore) Complete(ctx context.Context, a provider.Attempt, inspector provider.Inspector) (KnownReadResult, error) {
	var empty KnownReadResult
	if err := provider.ValidateAttempt(a); err != nil {
		return empty, err
	}
	tx, err := s.begin(ctx)
	if err != nil {
		return empty, err
	}
	if _, err = lockKnownReadAttempt(ctx, tx, a); err != nil {
		_ = tx.Rollback()
		return empty, err
	}
	if err = tx.Commit(); err != nil {
		return empty, err
	}
	verified, err := provider.ReconcileVerified(ctx, a, inspector, s.verifier)
	if err != nil {
		return empty, err
	}
	o := verified.Observation
	id := s.verifier.VerifierID()
	if verified.Resolution != provider.ResolutionEffectObserved || o.Receipt == nil || !validPermitEvidence(id) || !o.ObservedAt.Equal(o.ObservedAt.Truncate(time.Microsecond)) {
		return empty, ErrKnownReadDenied
	}
	result := KnownReadResult{Attempt: a, ReceiptID: o.Receipt.ReceiptID, EvidenceDigest: o.EvidenceDigest, Evidence: o.Evidence, VerifierID: id, ObservedAt: o.ObservedAt.UTC()}
	tx, err = s.begin(ctx)
	if err != nil {
		return empty, err
	}
	defer tx.Rollback()
	state, err := lockKnownReadAttempt(ctx, tx, a)
	if err != nil {
		return empty, err
	}
	if state == "SUCCEEDED" {
		old, err := readKnownReadResult(ctx, tx, a)
		if err != nil || old.ReceiptID != result.ReceiptID || old.EvidenceDigest != result.EvidenceDigest || old.VerifierID != result.VerifierID || !old.ObservedAt.Equal(result.ObservedAt) || !bytes.Equal(old.Evidence, result.Evidence) {
			return empty, ErrKnownReadConflict
		}
		if err = tx.Commit(); err != nil {
			return empty, err
		}
		return old, nil
	}
	if state != "DISPATCHING" {
		return empty, ErrKnownReadDenied
	}
	err = tx.QueryRowContext(ctx, `INSERT INTO guard_known_read_results(tenant_id,operation_id,permit_id,attempt_id,action_hash,provider_id,idempotency_key,receipt_id,evidence_digest,evidence_bytes,verifier_id,observed_at)
VALUES($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7,$8,$9,$10,$11,$12) RETURNING recorded_at`, a.TenantID, a.OperationID, a.PermitID, a.AttemptID, a.ActionHash, a.ProviderID, a.IdempotencyKey, result.ReceiptID, result.EvidenceDigest, result.Evidence, result.VerifierID, result.ObservedAt).Scan(&result.RecordedAt)
	if err != nil {
		return empty, fmt.Errorf("%w: write known read result: %v", ErrKnownReadConflict, err)
	}
	res, err := tx.ExecContext(ctx, `UPDATE guard_operation_intents SET state='SUCCEEDED' WHERE tenant_id=$1 AND operation_id=$2::uuid AND permit_id=$3::uuid AND attempt_id=$4::uuid AND action_hash=$5 AND state='DISPATCHING'`, a.TenantID, a.OperationID, a.PermitID, a.AttemptID, a.ActionHash)
	if err != nil {
		return empty, err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return empty, ErrKnownReadConflict
	}
	if err = tx.Commit(); err != nil {
		return empty, fmt.Errorf("%w: commit outcome unknown: %v", ErrKnownReadDenied, err)
	}
	result.RecordedAt = result.RecordedAt.UTC()
	return result, nil
}

func readKnownReadResult(ctx context.Context, tx *sql.Tx, a provider.Attempt) (KnownReadResult, error) {
	r := KnownReadResult{Attempt: a}
	err := tx.QueryRowContext(ctx, `SELECT receipt_id,evidence_digest,evidence_bytes,verifier_id,observed_at,recorded_at FROM guard_known_read_results
WHERE tenant_id=$1 AND operation_id=$2::uuid AND permit_id=$3::uuid AND attempt_id=$4::uuid AND action_hash=$5 AND provider_id=$6 AND idempotency_key=$7`, a.TenantID, a.OperationID, a.PermitID, a.AttemptID, a.ActionHash, a.ProviderID, a.IdempotencyKey).Scan(&r.ReceiptID, &r.EvidenceDigest, &r.Evidence, &r.VerifierID, &r.ObservedAt, &r.RecordedAt)
	if err != nil || r.EvidenceDigest != fmt.Sprintf("%x", sha256.Sum256(r.Evidence)) {
		return KnownReadResult{}, ErrKnownReadConflict
	}
	r.ObservedAt = r.ObservedAt.UTC()
	r.RecordedAt = r.RecordedAt.UTC()
	return r, nil
}

// Read returns historical immutable success, not current publication
// permission. It does not call the provider or grant a second dispatch.
func (s *KnownReadResultStore) Read(ctx context.Context, a provider.Attempt) (KnownReadResult, error) {
	if err := provider.ValidateAttempt(a); err != nil {
		return KnownReadResult{}, err
	}
	tx, err := s.begin(ctx)
	if err != nil {
		return KnownReadResult{}, err
	}
	defer tx.Rollback()
	state, err := lockKnownReadAttempt(ctx, tx, a)
	if err != nil || state != "SUCCEEDED" {
		return KnownReadResult{}, ErrKnownReadDenied
	}
	r, err := readKnownReadResult(ctx, tx, a)
	if err != nil {
		return KnownReadResult{}, err
	}
	if err = tx.Commit(); err != nil {
		return KnownReadResult{}, err
	}
	return r, nil
}

// ReadCurrent checks the separately observed current authority against the
// original immutable Permit evidence. It is a bounded read-stage observation,
// not a durable permission to publish after revocation.
func (s *KnownReadResultStore) ReadCurrent(ctx context.Context, a provider.Attempt, resolved action.ActionRequest, current issuer.Authorization) (KnownReadResult, error) {
	if !current.MatchesResolvedAction(resolved, time.Now()) || a.TenantID != resolved.TenantID || a.OperationID != resolved.OperationID || a.ActionHash != current.ActionHash {
		return KnownReadResult{}, ErrKnownReadDenied
	}
	tx, err := s.begin(ctx)
	if err != nil {
		return KnownReadResult{}, err
	}
	defer tx.Rollback()
	var intact bool
	err = tx.QueryRowContext(ctx, `SELECT EXISTS(
 SELECT 1 FROM guard_permit_authority_evidence e JOIN guard_permits p USING(tenant_id,operation_id,permit_id,action_hash)
 JOIN guard_operation_intents i USING(tenant_id,operation_id,permit_id,action_hash)
 WHERE e.tenant_id=$1 AND e.operation_id=$2::uuid AND e.permit_id=$3::uuid AND i.attempt_id=$4::uuid AND e.action_hash=$5 AND i.state='SUCCEEDED'
 AND p.state='CLAIMED' AND p.revoked_at IS NULL AND clock_timestamp()<p.expires_at AND clock_timestamp()<$6
 AND e.run_id=$7 AND e.runtime_attempt_id=$8 AND e.turn_id=$9 AND e.decision_id=$10 AND e.plan_id=$11 AND e.plan_hash=$12 AND e.step_id=$13
 AND e.capability_id=$14 AND e.capability_version=$15 AND e.capability_contract_sha256=$16 AND e.resource_ref=$17
 AND e.binding_digest=$18 AND e.audience=$19 AND e.policy_version=$20 AND e.approval_ref=$21 AND e.risk_revision=$22)`,
		a.TenantID, a.OperationID, a.PermitID, a.AttemptID, a.ActionHash, current.ValidUntil, current.RunID, current.RuntimeAttemptID, current.TurnID, current.DecisionID, current.PlanID, current.PlanHash, current.StepID, current.CapabilityID, current.CapabilityVersion, current.CapabilityContractSHA256, resolved.ResourceRef, current.ToolBindingDigest, current.Audience, current.PolicyVersion, current.ApprovalRef, current.RiskRevision).Scan(&intact)
	if err != nil || !intact {
		return KnownReadResult{}, ErrKnownReadDenied
	}
	result, err := readKnownReadResult(ctx, tx, a)
	if err != nil {
		return KnownReadResult{}, err
	}
	if err = tx.Commit(); err != nil {
		return KnownReadResult{}, err
	}
	return result, nil
}
