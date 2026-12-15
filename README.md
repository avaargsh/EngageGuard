# EngageGuard

Go-based Action Authorization and Trusted Execution Guard for Agent systems.

## Quickstart (local development)

This Quickstart only builds and tests the library and does not enable any protected execution.

Prerequisites:

- Go 1.26.0 or newer. `go.mod` declares `go 1.26.0` and has no `toolchain` directive. GNU Make reads that directive (a later `toolchain` line would take its place), sets `GOTOOLCHAIN=local`, and exits if `go` is missing or older. It does not download a toolchain. GitHub Actions currently installs Go 1.26.12, which meets this minimum.
- GNU Make. BSD Make cannot run the root Makefile.
- PostgreSQL is optional. Integration tests that need a database run only when `GUARD_PG_DSN` is set. CI sets `postgres://guard_ci:guard-ci-pass@127.0.0.1:5432/guard_ci?sslmode=disable` against PostgreSQL 16. Leave `GUARD_LIVE_RUNTIME_SAFETY` and `GUARD_EXTERNAL_LIVE_PLAN` unset for a normal local run; those tests stay skipped unless the variable is exactly `1`.

```bash
git clone https://github.com/avaargsh/EngageGuard.git
cd EngageGuard
make test
make vet
make build
```

`make` with no target prints `help`. `make fmt-check` runs `gofmt -l .` and exits non-zero when that list is non-empty. It does not rewrite files. The Go sources in this repository are already gofmt-clean, so a fresh checkout prints `gofmt -l: no unformatted Go files` and exits 0. `make clean` runs `go clean ./...`.

What to expect: there is no `cmd/` program. `make build` compiles the library packages and produces no runnable binary. Without `GUARD_PG_DSN`, PostgreSQL tests under `internal/acceptance/postgres` skip with `GUARD_PG_DSN required for real PostgreSQL integration`, and `TestHTTPAdmissionUsesPostgresOperationReplayAndConflict` skips with `GUARD_PG_DSN required for real HTTP admission integration`. `TestLiveRuntimeRunSafetyAuthority` skips with `pinned Runtime service integration only` unless `GUARD_LIVE_RUNTIME_SAFETY=1`. `TestExternalLiveDecisionPlanClient` skips with `source-pinned same-Run cross-service CI only` unless `GUARD_EXTERNAL_LIVE_PLAN=1`. Tests in `internal/action`, the remaining `internal/admission` packages, and `internal/executorpep` run with no database.

## Product boundary

EngageGuard owns canonical action resolution, authorization decisions, risk evaluation, approval requests, one-time permits, protected Action Operations, operation receipts and audit evidence. It does not own Agent Run or Task lifecycle.

## Authority split

- Runtime sends an untrusted `ActionSubmission` with a persisted `Idempotency-Key`; `capability` is only an id/version selector.
- EngageGuard derives authenticated identity, validates authoritative Run/Plan state, resolves the current capability contract digest and ToolBinding from trusted registries, and generates `operation_id`. Caller-supplied `contract_sha256` is rejected.
- `SubmissionDigest` is an exact-byte replay fingerprint for tenant-scoped idempotency. It is not an approval hash.
- Internal resolved `ActionRequest` is canonicalized with RFC 8785 JCS and hashed using `engageguard/action-hash/v1\0`. Approval and Permit bind this digest.
- A separately deployed Trusted Executor must validate a one-time Permit and durable intent before any protected side effect.

## Implemented primitives in this PR stack

- Caller-only ActionSubmission schema and strict parser.
- Stable Idempotency-Key syntax validation and exact-byte SubmissionDigest.
- Guard-internal ActionRequest with tenant/subject/actor/workload, operation, capability contract, binding, policy and audience.
- RFC 8785 JCS canonicalization, shared numeric and resolved-action vectors, duplicate-key/Unicode/depth validation.
- `workspace.write` argument allowlist and lexical path checks.
- Historical fixed-shape WorkspaceWrite v0.1 hash retained as a compatibility vector, not a general executor.

Runnable examples of these primitives: [docs/usage-examples.md](docs/usage-examples.md).

## Still required before protected execution

The HTTP Admission, PostgreSQL acceptance, migration, SPIFFE identity, Permit-claim and ledger-integrity work is being developed as a stacked Draft PR series. These slices are not a production authorization path by themselves. The following remain release gates:

- Consumer ratification and shared generic Go/Python/TypeScript ActionHash fixtures.
- Production mTLS listener, certificate rotation/revocation, and authoritative RunVerifier.
- PostgreSQL unique idempotency index, restart/lost-ACK recovery and tenant isolation.
- Trusted policy/revocation source, approval workflow and signed one-time Permit issuance.
- Trusted Executor with root-constrained filesystem operations.
- Durable Operation Journal, UNKNOWN reconciliation and crash-window recovery.

**Protected side effects must remain disabled** until the full authorization, execution and recovery path is independently verified. A matching hash, an accepted submission, or a claimed Permit intent alone does not authorize execution.
