-- Approval v19 candidate. Canonical bytes; schema placeholder is resolved by the migration runner.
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
-- statement break
CREATE UNIQUE INDEX guard_approval_operation_once ON __SCHEMA__.guard_approval_events (tenant_id, operation_id) WHERE revision = 1;
-- statement break
CREATE FUNCTION __SCHEMA__.guard_approval_reject_rewrite() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN RAISE EXCEPTION 'approval history is append-only'; END;
$$;
-- statement break
CREATE TRIGGER guard_approval_no_rewrite BEFORE UPDATE OR DELETE OR TRUNCATE ON __SCHEMA__.guard_approval_events
FOR EACH STATEMENT EXECUTE FUNCTION __SCHEMA__.guard_approval_reject_rewrite();
-- statement break
REVOKE ALL ON __SCHEMA__.guard_approval_events FROM PUBLIC;

-- Necessary-only state conformance. Authentication and least-privilege
-- deployment are separate gates. Unique keys arbitrate concurrent inserts;
-- a visible predecessor is required and immutable, so no UPDATE lock is needed.
-- statement break
CREATE FUNCTION __SCHEMA__.guard_approval_validate_append() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
DECLARE
  s jsonb := NEW.snapshot;
  p jsonb;
  b jsonb;
  k text;
  keys text[] := ARRAY['ID','Binding','Requester','Status','Revision','CreatedAt','ExpiresAt','DecisionID','Reviewer','DecidedAt','RevocationID','RevokedBy','RevokedAt'];
  binding_keys text[] := ARRAY['TenantID','OperationID','ActionHash','PolicyVersion'];
  created timestamptz;
  expires timestamptz;
  decided timestamptz;
  revoked timestamptz;
  db_now timestamptz := clock_timestamp();
  zero_time constant timestamptz := '0001-01-01 00:00:00+00';
BEGIN
  IF jsonb_typeof(s) IS DISTINCT FROM 'object' OR NOT (s ?& keys)
      OR s - keys <> '{}'::jsonb
      OR jsonb_typeof(s->'Revision') IS DISTINCT FROM 'number' THEN
    RAISE EXCEPTION USING ERRCODE='23514', MESSAGE='invalid approval snapshot shape';
  END IF;
  FOREACH k IN ARRAY ARRAY['ID','Requester','Status','CreatedAt','ExpiresAt','DecisionID','Reviewer','DecidedAt','RevocationID','RevokedBy','RevokedAt'] LOOP
    IF jsonb_typeof(s->k) IS DISTINCT FROM 'string' THEN
      RAISE EXCEPTION USING ERRCODE='23514', MESSAGE='invalid approval field type';
    END IF;
  END LOOP;
  b := s->'Binding';
  IF jsonb_typeof(b) IS DISTINCT FROM 'object' OR NOT (b ?& binding_keys)
      OR b - binding_keys <> '{}'::jsonb THEN
    RAISE EXCEPTION USING ERRCODE='23514', MESSAGE='invalid approval binding shape';
  END IF;
  FOREACH k IN ARRAY binding_keys LOOP
    IF jsonb_typeof(b->k) IS DISTINCT FROM 'string'
       OR NOT (length(b->>k) BETWEEN 1 AND 512 AND (b->>k) COLLATE "C" ~ '^[!-~]+$') THEN
      RAISE EXCEPTION USING ERRCODE='23514', MESSAGE='invalid approval binding';
    END IF;
  END LOOP;
  IF NOT ((b->>'ActionHash') COLLATE "C" ~ '^[0-9a-f]{64}$')
     OR NOT (length(s->>'ID') BETWEEN 1 AND 512 AND (s->>'ID') COLLATE "C" ~ '^[!-~]+$')
     OR NOT (length(s->>'Requester') BETWEEN 1 AND 512 AND (s->>'Requester') COLLATE "C" ~ '^[!-~]+$') THEN
    RAISE EXCEPTION USING ERRCODE='23514', MESSAGE='invalid approval identity';
  END IF;
  -- Require finite, explicit UTC-offset timestamps; reject special PostgreSQL
  -- date literals such as now/infinity, which are not immutable audit values.
  FOREACH k IN ARRAY ARRAY['CreatedAt','ExpiresAt','DecidedAt','RevokedAt'] LOOP
    IF NOT ((s->>k) COLLATE "C" ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?(Z|[+-][0-9]{2}:[0-9]{2})$') THEN
      RAISE EXCEPTION USING ERRCODE='23514', MESSAGE='invalid approval timestamp encoding';
    END IF;
  END LOOP;
  created := (s->>'CreatedAt')::timestamptz;
  expires := (s->>'ExpiresAt')::timestamptz;
  decided := (s->>'DecidedAt')::timestamptz;
  revoked := (s->>'RevokedAt')::timestamptz;
  IF NOT (isfinite(created) AND isfinite(expires) AND isfinite(decided) AND isfinite(revoked))
     OR created <= zero_time OR created > db_now OR expires <= created THEN
    RAISE EXCEPTION USING ERRCODE='23514', MESSAGE='invalid approval time window';
  END IF;

  IF NEW.revision = 1 THEN
    IF s->>'Status' <> 'PENDING' OR s->>'DecisionID' <> '' OR s->>'Reviewer' <> ''
       OR decided <> zero_time OR s->>'RevocationID' <> '' OR s->>'RevokedBy' <> ''
       OR revoked <> zero_time OR expires <= db_now THEN
      RAISE EXCEPTION USING ERRCODE='23514', MESSAGE='invalid initial approval';
    END IF;
    RETURN NEW;
  END IF;

  SELECT snapshot INTO p FROM __SCHEMA__.guard_approval_events
    WHERE tenant_id=NEW.tenant_id AND approval_id=NEW.approval_id
      AND revision=NEW.revision-1;
  IF NOT FOUND THEN
    RAISE EXCEPTION USING ERRCODE='23514', MESSAGE='approval predecessor missing';
  END IF;
  IF (p->>'RevokedAt')::timestamptz <> zero_time THEN
    RAISE EXCEPTION USING ERRCODE='23514', MESSAGE='approval already revoked';
  END IF;

  IF revoked = zero_time THEN
    IF NEW.revision <> 2 OR p->>'Status' <> 'PENDING'
       OR s->>'Status' NOT IN ('APPROVED','REJECTED')
       OR NOT (length(s->>'DecisionID') BETWEEN 1 AND 512 AND (s->>'DecisionID') COLLATE "C" ~ '^[!-~]+$')
       OR NOT (length(s->>'Reviewer') BETWEEN 1 AND 512 AND (s->>'Reviewer') COLLATE "C" ~ '^[!-~]+$')
       OR s->>'Reviewer' = s->>'Requester'
       OR decided < created OR decided >= expires OR decided > db_now
       OR expires <= db_now
       OR s - ARRAY['Revision','Status','DecisionID','Reviewer','DecidedAt']
          <> p - ARRAY['Revision','Status','DecisionID','Reviewer','DecidedAt'] THEN
      RAISE EXCEPTION USING ERRCODE='23514', MESSAGE='invalid approval decision transition';
    END IF;
  ELSE
    IF NOT (length(s->>'RevocationID') BETWEEN 1 AND 512 AND (s->>'RevocationID') COLLATE "C" ~ '^[!-~]+$')
       OR NOT (length(s->>'RevokedBy') BETWEEN 1 AND 512 AND (s->>'RevokedBy') COLLATE "C" ~ '^[!-~]+$')
       OR revoked < created OR revoked < decided OR revoked > db_now
       OR s - ARRAY['Revision','RevocationID','RevokedBy','RevokedAt']
          <> p - ARRAY['Revision','RevocationID','RevokedBy','RevokedAt'] THEN
      RAISE EXCEPTION USING ERRCODE='23514', MESSAGE='invalid approval revocation transition';
    END IF;
  END IF;
  RETURN NEW;
END;
$$;
-- statement break
CREATE TRIGGER guard_approval_validate_append BEFORE INSERT ON __SCHEMA__.guard_approval_events
FOR EACH ROW EXECUTE FUNCTION __SCHEMA__.guard_approval_validate_append();
-- statement break
ALTER TABLE __SCHEMA__.guard_approval_events ENABLE ALWAYS TRIGGER guard_approval_validate_append;
-- statement break
ALTER TABLE __SCHEMA__.guard_approval_events ENABLE ALWAYS TRIGGER guard_approval_no_rewrite;
