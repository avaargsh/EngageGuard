package admission

import (
	"context"
	"database/sql"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"

	"github.com/avaargsh/EngageGuard/internal/acceptance/postgres"
)

// Test-only PostgreSQL wire fault, restricted to the disposable plaintext
// loopback CI database. The driver still executes its real transaction.
// A simple-query COMMIT frame is either withheld before sending, or sent
// normally and its genuine backend CommandComplete is withheld on Read.
type commitWireFault struct {
	net.Conn
	before  bool
	armed   atomic.Bool
	sent    atomic.Bool
	dropped atomic.Bool
	pending []byte
}

func (c *commitWireFault) Write(p []byte) (int, error) {
	if len(p) >= 6 && p[0] == 'Q' && int(binary.BigEndian.Uint32(p[1:5])) == len(p)-1 &&
		p[len(p)-1] == 0 && strings.EqualFold(strings.TrimSpace(string(p[5:len(p)-1])), "commit") {
		if c.before {
			c.dropped.Store(true)
			_ = c.Conn.Close()
			return 0, io.ErrUnexpectedEOF
		}
		// Arm before Write: pgx may receive backend data concurrently.
		// A successful full send is separately required by the assertion.
		c.armed.Store(true)
		n, err := c.Conn.Write(p)
		if n == len(p) && err == nil {
			c.sent.Store(true)
		}
		return n, err
	}
	return c.Conn.Write(p)
}

func (c *commitWireFault) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if len(c.pending) == 0 {
		var header [5]byte
		if _, err := io.ReadFull(c.Conn, header[:]); err != nil {
			return 0, err
		}
		length := binary.BigEndian.Uint32(header[1:])
		if length < 4 || length > 64<<20 {
			return 0, errors.New("invalid test PostgreSQL backend frame")
		}
		body := make([]byte, int(length)-4)
		if _, err := io.ReadFull(c.Conn, body); err != nil {
			return 0, err
		}
		if !c.before && c.armed.Load() && header[0] == 'C' && string(body) == "COMMIT\x00" {
			c.dropped.Store(true)
			_ = c.Conn.Close()
			return 0, io.ErrUnexpectedEOF
		}
		c.pending = append(header[:], body...)
	}
	n := copy(p, c.pending)
	c.pending = c.pending[n:]
	return n, nil
}

func TestOriginalIdentityDatabaseCommitWireLossCandidate(t *testing.T) {
	schema, writerRole, readerRole, admin, writer, reader, config := isolatedBoundAdmissionPostgresWithConfig(t)
	if config == nil || config.Host != "127.0.0.1" || config.TLSConfig != nil || len(config.Fallbacks) != 0 ||
		!strings.HasPrefix(config.Database, "guard_bound_ci_") || config.User != writerRole {
		t.Fatal("wire fault requires isolated loopback CI writer with sslmode=disable")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	healthy, err := postgres.NewOriginalIdentityCandidateWriter(writer, schema, writerRole, readerRole)
	if err != nil {
		t.Fatal(err)
	}
	source, err := postgres.NewOriginalIdentityCandidateReader(reader, schema, writerRole, readerRole)
	if err != nil {
		t.Fatal(err)
	}
	identity := postgres.OriginalRuntimeIdentity{
		SchemaVersion: "guard.original-runtime-identity.v1", TenantID: "tenant-wire",
		SubjectID: "subject-wire", ActorID: "actor-wire", WorkloadID: "workload-wire",
		ServiceID: "agent-runtime", SPIFFEID: runtimeSPIFFE, TrustRootSHA256: strings.Repeat("a", 64),
	}
	raw := []byte(goodBody())
	for i, before := range []bool{false, true} {
		name := "committed_ack_lost"
		if before {
			name = "commit_not_sent"
		}
		t.Run(name, func(t *testing.T) {
			cfg := config.Copy()
			cfg.DefaultQueryExecMode = pgx.QueryExecModeSimpleProtocol
			dial := cfg.DialFunc
			connected := make(chan *commitWireFault, 1)
			var dialCount atomic.Int32
			var loginAttempts atomic.Int32
			var cleanupDone <-chan struct{}
			cfg.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
				// pgx asyncClose invokes CancelRequest through this same
				// DialFunc. That is a separate cleanup socket, not a new
				// database/sql session. BeforeConnect below fences logins.
				if dialCount.Add(1) != 1 {
					return dial(ctx, network, address)
				}
				conn, err := dial(ctx, network, address)
				if err != nil {
					return nil, err
				}
				fault := &commitWireFault{Conn: conn, before: before}
				select {
				case connected <- fault:
				default:
					_ = conn.Close()
					return nil, errors.New("unexpected fault connection retry")
				}
				return fault, nil
			}
			pool := stdlib.OpenDB(*cfg,
				stdlib.OptionBeforeConnect(func(_ context.Context, _ *pgx.ConnConfig) error {
					if loginAttempts.Add(1) != 1 {
						return errors.New("unexpected faulted business session retry")
					}
					return nil
				}),
				stdlib.OptionAfterConnect(func(_ context.Context, conn *pgx.Conn) error {
					cleanupDone = conn.PgConn().CleanupDone()
					return nil
				}))
			pool.SetMaxOpenConns(1)
			defer pool.Close()
			var pid int
			if err := pool.QueryRowContext(ctx, "SELECT pg_backend_pid()").Scan(&pid); err != nil {
				t.Fatal(err)
			}
			var fault *commitWireFault
			select {
			case fault = <-connected:
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			adapter, err := postgres.NewOriginalIdentityCandidateWriter(pool, schema, writerRole, readerRole)
			if err != nil {
				t.Fatal(err)
			}
			op, created, err := adapter.AcceptOriginalIdentity(ctx, identity, name, raw)
			if err == nil || !strings.Contains(err.Error(), "commit Guard acceptance") ||
				created || op != (postgres.Operation{}) || !fault.dropped.Load() || fault.sent.Load() == before || loginAttempts.Load() != 1 {
				t.Fatalf("fault did not reach exact COMMIT boundary: %+v created=%v err=%v sent=%v dropped=%v logins=%d dials=%d",
					op, created, err, fault.sent.Load(), fault.dropped.Load(), loginAttempts.Load(), dialCount.Load())
			}
			// Wait for the actual faulted backend to terminate before checking
			// durability, including rollback of the unsent-COMMIT case.
			if err := pool.Close(); err != nil {
				t.Fatal(err)
			}
			if cleanupDone == nil {
				t.Fatal("missing pgx cleanup completion channel")
			}
			select {
			case <-cleanupDone:
			case <-ctx.Done():
				t.Fatal("pgx async cleanup did not finish")
			}
			if loginAttempts.Load() != 1 {
				t.Fatalf("faulted writer attempted new business session: %d", loginAttempts.Load())
			}
			t.Logf("faulted driver cleanup: business_logins=%d transport_dials=%d", loginAttempts.Load(), dialCount.Load())
			ticker := time.NewTicker(20 * time.Millisecond)
			defer ticker.Stop()
			for {
				var exists bool
				if err := admin.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_stat_activity WHERE pid=$1 AND usename=$2)", pid, writerRole).Scan(&exists); err != nil {
					t.Fatal(err)
				}
				if !exists {
					break
				}
				select {
				case <-ctx.Done():
					t.Fatal("faulted backend did not terminate")
				case <-ticker.C:
				}
			}
			var committedID string
			err = admin.QueryRowContext(ctx, "SELECT operation_id FROM guard_action_operations WHERE tenant_id=$1 AND submission_key=$2", identity.TenantID, name).Scan(&committedID)
			if before {
				if !errors.Is(err, sql.ErrNoRows) {
					t.Fatalf("unsent COMMIT left an operation: %q %v", committedID, err)
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				got, original, err := source.ReadOriginalIdentity(ctx, identity.TenantID, committedID)
				if err != nil || original != identity || got.Operation.SubmissionKey != name || string(got.Raw) != string(raw) {
					t.Fatalf("committed evidence before replay: %+v %+v %v", got.Operation, original, err)
				}
			}
			checkCounts := func(want int) {
				t.Helper()
				var ops, snapshots, identities, events, permits int
				if err := admin.QueryRowContext(ctx, `SELECT
					(SELECT count(*) FROM guard_action_operations),
					(SELECT count(*) FROM guard_accepted_submission_snapshots),
					(SELECT count(*) FROM guard_original_runtime_identities),
					(SELECT count(*) FROM guard_outbox_events),
					(SELECT count(*) FROM guard_permits)`).Scan(&ops, &snapshots, &identities, &events, &permits); err != nil {
					t.Fatal(err)
				}
				if ops != want || snapshots != want || identities != want || events != want || permits != 0 {
					t.Fatalf("ledger counts want %d: %d %d %d %d %d", want, ops, snapshots, identities, events, permits)
				}
			}
			if before {
				checkCounts(i)
			} else {
				checkCounts(i + 1)
			}
			recovered, created, err := healthy.AcceptOriginalIdentity(ctx, identity, name, raw)
			if err != nil || created != before || (!before && recovered.OperationID != committedID) || recovered.OperationID == "" {
				t.Fatalf("healthy retry: %+v %v %v", recovered, created, err)
			}
			got, original, err := source.ReadOriginalIdentity(ctx, identity.TenantID, recovered.OperationID)
			if err != nil || original != identity || got.Operation != recovered || string(got.Raw) != string(raw) {
				t.Fatalf("recovered original evidence: %+v %+v %v", got.Operation, original, err)
			}
			checkCounts(i + 1)
			t.Logf("GUARD_ORIGINAL_IDENTITY_DB_COMMIT_WIRE_CASE_PASS case=%s wire_drop=true driver_error=true independent_read=true records=%d permits=0", name, i+1)
		})
		if t.Failed() {
			return
		}
	}
	t.Log("GUARD_ORIGINAL_IDENTITY_DB_COMMIT_WIRE_CANDIDATE_PASS postgres=real precommit=rollback postcommit=ack_lost replay=exact permits=0 production=false")
}
