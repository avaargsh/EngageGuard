package approval

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var schemaName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)

type Postgres struct {
	db     *sql.DB
	schema string
	table  string
}

// NewPostgres is an isolated adapter candidate. Production admission must
// independently pin schema ownership, trigger identity and database roles.
func NewPostgres(db *sql.DB, schema string) (*Postgres, error) {
	if db == nil || !schemaName.MatchString(schema) || strings.HasPrefix(schema, "pg_") || schema == "information_schema" {
		return nil, ErrInvalid
	}
	return &Postgres{db: db, schema: schema, table: `"` + schema + `".guard_approval_events`}, nil
}
func (p *Postgres) Ledger() *Ledger { return &Ledger{backend: p} }

type pgApprovalTx struct {
	tx    *sql.Tx
	ctx   context.Context
	table string
	b     Binding
	id    string
}

func (p *Postgres) transact(ctx context.Context, b Binding, id string, fn func(ledgerTx) (Record, error)) (Record, error) {
	if p == nil || p.db == nil || ctx == nil || !b.valid() || !validID(id) {
		return Record{}, ErrInvalid
	}
	tx, err := p.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return Record{}, err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `SET LOCAL search_path = pg_catalog`); err != nil {
		return Record{}, err
	}
	key := "guard-approval:" + strconv.Itoa(len(b.TenantID)) + ":" + b.TenantID + ":" + id
	if _, err = tx.ExecContext(ctx, `SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended($1,0))`, key); err != nil {
		return Record{}, err
	}
	if err = verifyApprovalCatalog(ctx, tx, p.schema, p.table); err != nil {
		return Record{}, err
	}
	r, err := fn(&pgApprovalTx{tx: tx, ctx: ctx, table: p.table, b: b, id: id})
	if err != nil {
		return Record{}, err
	}
	if err = tx.Commit(); err != nil {
		return Record{}, fmt.Errorf("%w: %v", ErrCommitUnknown, err)
	}
	return r, nil
}
func (x *pgApprovalTx) current() (Record, error) {
	var raw []byte
	var rev uint64
	var operation string
	err := x.tx.QueryRowContext(x.ctx, `SELECT revision,operation_id,snapshot FROM `+x.table+` WHERE tenant_id=$1 AND approval_id=$2 ORDER BY revision DESC LIMIT 1`, x.b.TenantID, x.id).Scan(&rev, &operation, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return Record{}, ErrNotFound
	}
	if err != nil {
		return Record{}, err
	}
	var r Record
	if err = json.Unmarshal(raw, &r); err != nil {
		return Record{}, err
	}
	if !r.valid() || r.Revision != rev || r.ID != x.id || r.Binding != x.b || operation != r.Binding.OperationID {
		return Record{}, ErrInvalid
	}
	return r, nil
}
func (x *pgApprovalTx) clock() (time.Time, error) {
	var now time.Time
	err := x.tx.QueryRowContext(x.ctx, `SELECT pg_catalog.clock_timestamp()`).Scan(&now)
	return now.UTC(), err
}
func (x *pgApprovalTx) append(r Record, expected uint64) error {
	if !r.valid() || r.Binding != x.b || r.ID != x.id || r.Revision != expected+1 {
		return ErrInvalid
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return err
	}
	res, err := x.tx.ExecContext(x.ctx, `INSERT INTO `+x.table+` (tenant_id,approval_id,operation_id,revision,snapshot)
 SELECT $1,$2,$3,$4,$5::jsonb WHERE COALESCE((SELECT max(revision) FROM `+x.table+` WHERE tenant_id=$1 AND approval_id=$2),0)=$6 ON CONFLICT DO NOTHING`, r.Binding.TenantID, r.ID, r.Binding.OperationID, r.Revision, string(raw), expected)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrConflict
	}
	return nil
}
func (p *Postgres) Create(ctx context.Context, b Binding, id, requester string, expires time.Time) (Record, error) {
	if !validID(requester) || expires.IsZero() || !expires.Equal(expires.Truncate(time.Microsecond)) {
		return Record{}, ErrInvalid
	}
	return p.transact(ctx, b, id, func(tx ledgerTx) (Record, error) {
		old, err := tx.current()
		if err == nil {
			if old.Requester != requester || !old.ExpiresAt.Equal(expires) {
				return Record{}, ErrConflict
			}
			return old, nil
		}
		if !errors.Is(err, ErrNotFound) {
			return Record{}, err
		}
		now, err := tx.clock()
		if err != nil {
			return Record{}, err
		}
		r, err := New(id, b, requester, now, expires)
		if err != nil {
			return Record{}, err
		}
		if err = tx.append(r, 0); err != nil {
			return Record{}, err
		}
		return r, nil
	})
}

// Get returns historical state, not authorization to execute.
func (p *Postgres) Get(ctx context.Context, b Binding, id string) (Record, error) {
	return p.transact(ctx, b, id, func(tx ledgerTx) (Record, error) { return tx.current() })
}

// GetByOperation resolves the single approval for an exact authoritative
// binding. The attested revision-1 unique operation index and primary key
// let a single statement observe the latest revision without enumerating
// a tenant's approvals or racing two independent reads. This is read-only
// historical state, not an authorization or a reservation of that revision.
func (p *Postgres) GetByOperation(ctx context.Context, b Binding) (Record, error) {
	if p == nil || p.db == nil || ctx == nil || !b.valid() {
		return Record{}, ErrInvalid
	}
	tx, err := p.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted, ReadOnly: true})
	if err != nil {
		return Record{}, err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SET LOCAL search_path = pg_catalog`); err != nil {
		return Record{}, err
	}
	if err := verifyApprovalCatalog(ctx, tx, p.schema, p.table); err != nil {
		return Record{}, err
	}
	var id, operation string
	var revision uint64
	var raw []byte
	err = tx.QueryRowContext(ctx, `SELECT approval_id,operation_id,revision,snapshot FROM `+p.table+`
		WHERE tenant_id=$1 AND approval_id=(
			SELECT approval_id FROM `+p.table+` WHERE tenant_id=$1 AND operation_id=$2 AND revision=1
		)
		ORDER BY revision DESC LIMIT 1`, b.TenantID, b.OperationID).Scan(&id, &operation, &revision, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return Record{}, ErrNotFound
	}
	if err != nil {
		return Record{}, err
	}
	var r Record
	if err := json.Unmarshal(raw, &r); err != nil {
		return Record{}, err
	}
	if !r.valid() || r.ID != id || r.Revision != revision || r.Binding.TenantID != b.TenantID ||
		r.Binding.OperationID != operation || operation != b.OperationID {
		return Record{}, ErrAuthority
	}
	// Do not disclose the existence of an approval for a previous action
	// hash or policy version when current authoritative state has changed.
	if r.Binding != b {
		return Record{}, ErrNotFound
	}
	if err := tx.Commit(); err != nil {
		return Record{}, err
	}
	return r, nil
}

// GetEffectiveApproved reads the exact current approval and samples PostgreSQL's
// clock in the same attested transaction. Historical approval is not enough.
// A successful observation is necessary only: it is not a Permit, does not
// authorize an effect, and is not atomic with a subsequent issuance or dispatch.
func (p *Postgres) GetEffectiveApproved(ctx context.Context, b Binding, id string) (Record, error) {
	return p.transact(ctx, b, id, func(tx ledgerTx) (Record, error) {
		r, err := tx.current()
		if err != nil {
			return Record{}, err
		}
		now, err := tx.clock()
		if err != nil {
			return Record{}, err
		}
		if !r.EffectiveApproved(now) {
			return Record{}, ErrInactive
		}
		return r, nil
	})
}
