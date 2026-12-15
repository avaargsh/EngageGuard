//go:build linux

package admission

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"

	"github.com/avaargsh/EngageGuard/internal/acceptance/postgres"
)

const originalRestartChildEnv = "GUARD_ORIGINAL_RESTART_CHILD"

type originalRestartInput struct {
	DSN, Schema, WriterRole, ReaderRole, Key string
	Identity                                 postgres.OriginalRuntimeIdentity
	Raw                                      []byte
}

type originalRestartReceipt struct {
	PID, BackendPID int
	Operation       postgres.Operation
	Created         bool
}

// The helper runs in a fresh OS process, with only restricted writer
// credentials received over stdin. It never migrates or provisions roles.
// A control-pipe receipt is not a network admission receipt.
func TestOriginalIdentityRestartChild(t *testing.T) {
	if os.Getenv(originalRestartChildEnv) != "1" {
		return
	}
	var input originalRestartInput
	if err := json.NewDecoder(os.Stdin).Decode(&input); err != nil {
		t.Fatal("decode restart child input")
	}
	cfg, err := pgx.ParseConfig(input.DSN)
	if err != nil || cfg.Host != "127.0.0.1" || cfg.TLSConfig != nil ||
		!strings.HasPrefix(cfg.Database, "guard_bound_ci_") ||
		!strings.HasPrefix(input.WriterRole, "guard_bound_writer_") || cfg.User != input.WriterRole {
		t.Fatal("restart child requires disposable restricted writer configuration")
	}
	cfg.RuntimeParams["search_path"] = input.Schema
	pool := stdlib.OpenDB(*cfg)
	pool.SetMaxOpenConns(1)
	defer pool.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var backend int
	if err := pool.QueryRowContext(ctx, "SELECT pg_backend_pid()").Scan(&backend); err != nil {
		t.Fatal(err)
	}
	writer, err := postgres.NewOriginalIdentityCandidateWriter(pool, input.Schema, input.WriterRole, input.ReaderRole)
	if err != nil {
		t.Fatal(err)
	}
	op, created, err := writer.AcceptOriginalIdentity(ctx, input.Identity, input.Key, input.Raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.NewEncoder(os.Stdout).Encode(originalRestartReceipt{
		PID: os.Getpid(), BackendPID: backend, Operation: op, Created: created,
	}); err != nil {
		t.Fatal(err)
	}
	// Parent keeps the control pipe open until it kills the first process
	// or explicitly stops the recovered process. No graceful first exit.
	if _, err := io.Copy(io.Discard, os.Stdin); err != nil {
		t.Fatal(err)
	}
}

func TestOriginalIdentityProcessRestartCandidate(t *testing.T) {
	schema, writerRole, readerRole, admin, _, reader, cfg := isolatedBoundAdmissionPostgresWithConfig(t)
	if cfg == nil || cfg.Host != "127.0.0.1" || cfg.TLSConfig != nil ||
		len(cfg.Fallbacks) != 0 || !strings.HasPrefix(cfg.Database, "guard_bound_ci_") {
		t.Fatal("process restart requires isolated loopback CI database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	identity := postgres.OriginalRuntimeIdentity{
		SchemaVersion: "guard.original-runtime-identity.v1", TenantID: "tenant-restart",
		SubjectID: "subject-restart", ActorID: "actor-restart", WorkloadID: "workload-restart",
		ServiceID: "agent-runtime", SPIFFEID: runtimeSPIFFE, TrustRootSHA256: strings.Repeat("a", 64),
	}
	u := url.URL{Scheme: "postgres", User: url.UserPassword(cfg.User, cfg.Password),
		Host: net.JoinHostPort(cfg.Host, strconv.Itoa(int(cfg.Port))), Path: "/" + cfg.Database,
		RawQuery: "sslmode=disable"}
	input := originalRestartInput{
		DSN: u.String(), Schema: schema, WriterRole: writerRole, ReaderRole: readerRole,
		Key: "restart-original-key", Identity: identity, Raw: []byte(goodBody()),
	}
	source, err := postgres.NewOriginalIdentityCandidateReader(reader, schema, writerRole, readerRole)
	if err != nil {
		t.Fatal(err)
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	start := func() (*exec.Cmd, io.WriteCloser, originalRestartReceipt, func() error) {
		t.Helper()
		cmd := exec.CommandContext(ctx, executable, "-test.run=^TestOriginalIdentityRestartChild$", "-test.count=1")
		for _, env := range os.Environ() {
			if !strings.HasPrefix(env, originalRestartChildEnv+"=") && !strings.HasPrefix(env, "GUARD_PG_DSN=") {
				cmd.Env = append(cmd.Env, env)
			}
		}
		cmd.Env = append(cmd.Env, originalRestartChildEnv+"=1")
		in, err := cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		out, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		cmd.Stderr = os.Stderr
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		waited := false
		wait := func() error {
			waited = true
			return cmd.Wait()
		}
		t.Cleanup(func() {
			_ = in.Close()
			if !waited {
				_ = cmd.Process.Kill()
				_ = wait()
			}
		})
		if err := json.NewEncoder(in).Encode(input); err != nil {
			t.Fatal("send restart child input")
		}
		var result originalRestartReceipt
		if err := json.NewDecoder(out).Decode(&result); err != nil {
			t.Fatalf("child did not report committed receipt: %v", err)
		}
		if result.PID != cmd.Process.Pid || result.BackendPID <= 0 || result.Operation.OperationID == "" {
			t.Fatal("invalid child process receipt")
		}
		return cmd, in, result, wait
	}
	first, firstInput, initial, firstWait := start()
	if !initial.Created {
		t.Fatal("first process did not create operation")
	}
	verify := func(op postgres.Operation) {
		t.Helper()
		got, original, err := source.ReadOriginalIdentity(ctx, identity.TenantID, op.OperationID)
		if err != nil || original != identity || got.Operation != op || string(got.Raw) != string(input.Raw) ||
			op.SubmissionKey != input.Key || op.Status != "ACCEPTED" {
			t.Fatalf("durable evidence mismatch: %+v %+v %v", got.Operation, original, err)
		}
	}
	verify(initial.Operation)
	if err := first.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	err = firstWait()
	_ = firstInput.Close()
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("expected process termination: %v", err)
	}
	status, ok := exitErr.Sys().(syscall.WaitStatus)
	if !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL || ctx.Err() != nil {
		t.Fatalf("expected SIGKILL: %v", status)
	}
	// Confirm the killed process's database session is actually gone.
	for {
		var exists bool
		if err := admin.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_stat_activity WHERE pid=$1 AND usename=$2)", initial.BackendPID, writerRole).Scan(&exists); err != nil {
			t.Fatal(err)
		}
		if !exists {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("killed process backend still exists")
		case <-time.After(20 * time.Millisecond):
		}
	}
	verify(initial.Operation)
	second, secondInput, recovered, secondWait := start()
	if recovered.Created || recovered.Operation != initial.Operation ||
		recovered.PID == initial.PID || recovered.BackendPID == initial.BackendPID {
		t.Fatalf("fresh process did not recover original operation: %+v", recovered)
	}
	if err := secondInput.Close(); err != nil {
		t.Fatal(err)
	}
	if err := secondWait(); err != nil {
		t.Fatalf("recovered process exit: %v", err)
	}
	if second.ProcessState == nil || !second.ProcessState.Success() {
		t.Fatal("recovered process did not exit cleanly")
	}
	verify(recovered.Operation)
	var ops, snapshots, identities, events, permits int
	if err := admin.QueryRowContext(ctx, `SELECT
		(SELECT count(*) FROM guard_action_operations),
		(SELECT count(*) FROM guard_accepted_submission_snapshots),
		(SELECT count(*) FROM guard_original_runtime_identities),
		(SELECT count(*) FROM guard_outbox_events),
		(SELECT count(*) FROM guard_permits)`).Scan(&ops, &snapshots, &identities, &events, &permits); err != nil {
		t.Fatal(err)
	}
	if ops != 1 || snapshots != 1 || identities != 1 || events != 1 || permits != 0 {
		t.Fatalf("restart ledger counts: %d %d %d %d %d", ops, snapshots, identities, events, permits)
	}
	t.Log("GUARD_ORIGINAL_IDENTITY_PROCESS_RESTART_CANDIDATE_PASS sigkill=real fresh_process=true backend_replaced=true replay=exact records=1 permits=0 identity=fixture production=false")
}
