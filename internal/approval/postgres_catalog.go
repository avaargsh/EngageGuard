package approval

import (
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"strings"
)

//go:embed testdata/approval_candidate.sql
var approvalCatalogSource string

var ErrApprovalCatalogDrift = errors.New("approval ledger catalog drift")

// verifyApprovalCatalog is a necessary transaction-bound catalog check for
// the isolated candidate. It is not migration registration or proof against
// privileged concurrent administration or historical data corruption.
func verifyApprovalCatalog(ctx context.Context, tx *sql.Tx, schema, table string) error {
	fail := func(reason string, err error) error {
		return fmt.Errorf("%w: %s: %v", ErrApprovalCatalogDrift, reason, err)
	}
	// Keep a relation lock until this transaction ends, rather than trusting
	// an inspection performed on a separate pooled session. ACCESS SHARE
	// conflicts with ordinary ACCESS EXCLUSIVE DDL but not all privileged DDL.
	if _, err := tx.ExecContext(ctx, "LOCK TABLE "+table+" IN ACCESS SHARE MODE"); err != nil {
		return fail("lock pinned relation", err)
	}
	var oid int64
	if err := tx.QueryRowContext(ctx, `
		SELECT c.oid::bigint
		FROM pg_catalog.pg_class c
		JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
		WHERE c.oid=pg_catalog.to_regclass($1)
		  AND n.nspname=$2 AND c.relname='guard_approval_events'
		  AND c.relkind='r' AND c.relpersistence='p'
		  AND NOT c.relrowsecurity AND NOT c.relforcerowsecurity
	`, table, schema).Scan(&oid); err != nil {
		return fail("permanent pinned relation", err)
	}
	var columns string
	if err := tx.QueryRowContext(ctx, `
		SELECT coalesce(pg_catalog.string_agg(a.attname::text || ':' ||
		       pg_catalog.format_type(a.atttypid,a.atttypmod) || ':' ||
		       a.attnotnull::text,',' ORDER BY a.attnum),'')
		FROM pg_catalog.pg_attribute a
		WHERE a.attrelid=$1::oid AND a.attnum>0 AND NOT a.attisdropped
	`, oid).Scan(&columns); err != nil || columns != "tenant_id:text:true,approval_id:text:true,operation_id:text:true,revision:bigint:true,snapshot:jsonb:true" {
		return fail("ledger columns", err)
	}
	for _, key := range []struct {
		name, columns, predicate string
		primary                  bool
	}{
		{"guard_approval_events_pkey", "tenant_id,approval_id,revision", "", true},
		{"guard_approval_operation_once", "tenant_id,operation_id", "(revision = 1)", false},
	} {
		var intact bool
		err := tx.QueryRowContext(ctx, `
			SELECT EXISTS (
				SELECT 1 FROM pg_catalog.pg_index i
				JOIN pg_catalog.pg_class c ON c.oid=i.indexrelid
				JOIN pg_catalog.pg_am am ON am.oid=c.relam
				WHERE i.indrelid=$1::oid AND c.relname=$2 AND am.amname='btree'
				  AND i.indisunique AND i.indisvalid AND i.indisready AND i.indislive
				  AND i.indimmediate AND i.indisprimary=$3 AND i.indexprs IS NULL
				  AND i.indnatts=i.indnkeyatts
				  AND coalesce(pg_catalog.pg_get_expr(i.indpred,i.indrelid),'')=$4
				  AND (SELECT pg_catalog.string_agg(a.attname::text,',' ORDER BY k.ord)
				       FROM pg_catalog.unnest(i.indkey) WITH ORDINALITY k(attnum,ord)
				       JOIN pg_catalog.pg_attribute a
				         ON a.attrelid=i.indrelid AND a.attnum=k.attnum)=$5
			)
		`, oid, key.name, key.primary, key.predicate, key.columns).Scan(&intact)
		if err != nil || !intact {
			return fail("unique key "+key.name, err)
		}
	}
	var triggerCount int
	if err := tx.QueryRowContext(ctx, `
		SELECT count(*) FROM pg_catalog.pg_trigger
		WHERE tgrelid=$1::oid AND NOT tgisinternal
	`, oid).Scan(&triggerCount); err != nil || triggerCount != 2 {
		return fail("unexpected trigger count", err)
	}
	source := strings.ReplaceAll(approvalCatalogSource, "__SCHEMA__", "\"" + schema + "\"")
	for _, spec := range []struct {
		trigger, function string
		kind              int
	}{
		{"guard_approval_validate_append", "guard_approval_validate_append", 7},
		{"guard_approval_no_rewrite", "guard_approval_reject_rewrite", 58},
	} {
		prefix := "CREATE FUNCTION \"" + schema + "\"." + spec.function + "() RETURNS trigger\nLANGUAGE plpgsql SET search_path = pg_catalog AS $$"
		if strings.Count(source, prefix) != 1 {
			return fail("embedded function source "+spec.function, nil)
		}
		body := strings.SplitN(source, prefix, 2)[1]
		end := strings.Index(body, "$$;")
		if end < 0 {
			return fail("embedded function terminator "+spec.function, nil)
		}
		var actual string
		var safe bool
		err := tx.QueryRowContext(ctx, `
			SELECT p.prosrc,
			       t.tgenabled='A' AND t.tgtype=$3 AND NOT t.tgisinternal
			       AND t.tgqual IS NULL AND t.tgattr::text='' AND t.tgnargs=0
			       AND pg_catalog.octet_length(t.tgargs)=0
			       AND NOT t.tgdeferrable AND NOT t.tginitdeferred
			       AND n.nspname=$4 AND p.proname=$5 AND p.pronargs=0
			       AND p.prorettype='pg_catalog.trigger'::regtype
			       AND p.prolang=(SELECT oid FROM pg_catalog.pg_language WHERE lanname='plpgsql')
			       AND p.proconfig=ARRAY['search_path=pg_catalog']
			       AND NOT p.prosecdef AND NOT p.proleakproof
			       AND p.provolatile='v' AND NOT p.proisstrict AND p.proparallel='u'
			FROM pg_catalog.pg_trigger t
			JOIN pg_catalog.pg_proc p ON p.oid=t.tgfoid
			JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
			WHERE t.tgrelid=$1::oid AND t.tgname=$2
		`, oid, spec.trigger, spec.kind, schema, spec.function).Scan(&actual, &safe)
		if err != nil || !safe || actual != body[:end] {
			return fail("trigger or function "+spec.trigger, err)
		}
	}
	return nil
}
