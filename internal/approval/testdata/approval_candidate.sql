-- Isolated migration candidate; not yet registered in the production runner.
CREATE TABLE __SCHEMA__.guard_approval_events (
  tenant_id text NOT NULL,
  approval_id text NOT NULL,
  operation_id text NOT NULL,
  revision bigint NOT NULL CHECK (revision BETWEEN 1 AND 3),
  snapshot jsonb NOT NULL CHECK (jsonb_typeof(snapshot) = 'object'),
  PRIMARY KEY (tenant_id, approval_id, revision),
  CHECK ((snapshot->>'ID') IS NOT DISTINCT FROM approval_id),
  CHECK ((snapshot->'Binding'->>'TenantID') IS NOT DISTINCT FROM tenant_id),
  CHECK ((snapshot->'Binding'->>'OperationID') IS NOT DISTINCT FROM operation_id),
  CHECK ((snapshot->>'Revision') IS NOT DISTINCT FROM revision::text)
);
CREATE UNIQUE INDEX guard_approval_operation_once ON __SCHEMA__.guard_approval_events (tenant_id, operation_id) WHERE revision = 1;
CREATE FUNCTION __SCHEMA__.guard_approval_reject_rewrite() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN RAISE EXCEPTION 'approval history is append-only'; END;
$$;
CREATE TRIGGER guard_approval_no_rewrite BEFORE UPDATE OR DELETE OR TRUNCATE ON __SCHEMA__.guard_approval_events
FOR EACH STATEMENT EXECUTE FUNCTION __SCHEMA__.guard_approval_reject_rewrite();
REVOKE ALL ON __SCHEMA__.guard_approval_events FROM PUBLIC;
