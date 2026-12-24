# EngageGuard

Go-based Action Authorization and Trusted Execution Guard for Agent systems.

EngageGuard 是 ACP 的底层操作授权、安全治理与证据组件，不单独建设管理控制台。

## Try EngageGuard through ACP / 一句话体验

EngageGuard is the authorization component, not a second control panel.
For the integrated local development experience, follow the
[ACP native application install guide](https://github.com/avaargsh/agent-control-panel/blob/a73c7047b58de2b865c3455b3d9633bc7be7016d/deploy/dev/EXECUTION-INSTALL.md).
Use the trusted fixed ACP preview, verify the version and diagnostics, and
keep default dispatch and protected effects disabled. The separate
[Guard local reference guide](docs/local-reference-install.md) describes the
explicitly provisioned, isolated, single synthetic read path; it is not a
production deployment or universal Permit service.

## Quickstart (local development)

This Quickstart compiles and tests the packages and commands. It does not
start an authority, issue a Permit or enable protected execution.

Prerequisites:

- Go 1.26.0 or newer. `go.mod` declares `go 1.26.0` and has no `toolchain` directive. GNU Make reads that directive (a later `toolchain` line would take its place), sets `GOTOOLCHAIN=local`, and exits if `go` is missing or older. It does not download a toolchain. GitHub Actions currently installs Go 1.26.12, which meets this minimum.
- GNU Make. BSD Make cannot run the root Makefile.
- PostgreSQL is optional. Integration tests that need a database run only when `GUARD_PG_DSN` is set. CI sets `postgres://guard_ci:guard-ci-pass@127.0.0.1:5432/guard_ci?sslmode=disable` against PostgreSQL 16. Leave `GUARD_LIVE_RUNTIME_SAFETY` and `GUARD_EXTERNAL_LIVE_PLAN` unset for a normal local run; those tests stay skipped unless the variable is exactly `1`.

```bash
git clone https://github.com/avaargsh/EngageGuard.git
cd EngageGuard
make fmt-check
make test
make vet
make build
```

`make` with no target prints `help`. `make fmt-check` runs `gofmt -l .` and exits non-zero when that list is non-empty. It does not rewrite files. The Go sources in this repository are already gofmt-clean, so a fresh checkout prints `gofmt -l: no unformatted Go files` and exits 0. `make clean` runs `go clean ./...`.

What to expect: `make build` runs `go build ./...` as a compile check; it
does not install or leave a runnable binary. The checkout does contain two
commands: `cmd/local-reference` and `cmd/risk-authority`. To build their
executables without starting any service (Linux, trusted clean source):

```bash
out="$(mktemp -d)"
GOTOOLCHAIN=local go build -o "$out/local-reference" ./cmd/local-reference
GOTOOLCHAIN=local go build -o "$out/risk-authority" ./cmd/risk-authority
```

Both refuse missing arguments with usage and nonzero exit status. The
local-reference command needs a separately provisioned isolated PostgreSQL
database, private config and independent live authorities; risk-authority
needs its own database/schema, policy root and mTLS. Do not run initialization
or serve against existing or production state. Use the linked local-reference
guide for operator provisioning; there is no default authority or automatic
dispatch.

Without `GUARD_PG_DSN`, PostgreSQL tests under `internal/acceptance/postgres` skip with `GUARD_PG_DSN required for real PostgreSQL integration`, and `TestHTTPAdmissionUsesPostgresOperationReplayAndConflict` skips with `GUARD_PG_DSN required for real HTTP admission integration`. `TestLiveRuntimeRunSafetyAuthority` skips with `pinned Runtime service integration only` unless `GUARD_LIVE_RUNTIME_SAFETY=1`. `TestExternalLiveDecisionPlanClient` skips with `source-pinned same-Run cross-service CI only` unless `GUARD_EXTERNAL_LIVE_PLAN=1`. Tests in `internal/action`, the remaining `internal/admission` packages, and `internal/executorpep` run with no database.

## Product boundary

EngageGuard owns canonical action resolution, authorization decisions, risk evaluation, approval requests, one-time permits, protected Action Operations, operation receipts and audit evidence. It does not own Agent Run or Task lifecycle.

## Authority split

- Runtime sends an untrusted `ActionSubmission` with a persisted `Idempotency-Key`; `capability` is only an id/version selector.
- EngageGuard derives authenticated identity, validates authoritative Run/Plan state, resolves the current capability contract digest and ToolBinding from trusted registries, and generates `operation_id`. Caller-supplied `contract_sha256` is rejected.
- `SubmissionDigest` is an exact-byte replay fingerprint for tenant-scoped idempotency. It is not an approval hash.
- Internal resolved `ActionRequest` is canonicalized with RFC 8785 JCS and hashed using `engageguard/action-hash/v1\0`. Approval and Permit bind this digest.
- A separately deployed Trusted Executor must validate a one-time Permit and durable intent before any protected side effect.

## Implemented primitives

- Caller-only ActionSubmission schema and strict parser.
- Stable Idempotency-Key syntax validation and exact-byte SubmissionDigest.
- Guard-internal ActionRequest with tenant/subject/actor/workload, operation, capability contract, binding, policy and audience.
- RFC 8785 JCS canonicalization, shared numeric and resolved-action vectors, duplicate-key/Unicode/depth validation.
- `workspace.write` argument allowlist and lexical path checks.
- Historical fixed-shape WorkspaceWrite v0.1 hash retained as a compatibility vector, not a general executor.

Runnable examples of these primitives: [docs/usage-examples.md](docs/usage-examples.md).

## Run the local admission and Permit demo

Install Git, Bash, Go 1.26 or newer, and PostgreSQL server tools (`initdb` and `pg_ctl`).
Put them on `PATH` or make sure `pg_config --bindir` points to their installation.
Run this command as a regular user from the root of your EngageGuard checkout.

```sh
bash scripts/demo-local-admission.sh
```

The script initializes a temporary PostgreSQL cluster with a private Unix socket
and removes it on exit. The first Go run may download modules. Look for five passing tests on Linux, or four on other supported platforms
with an explicit message that the Linux-only worker termination test was not run.

- HTTP admission persists one Operation and outbox record. Identical replay
  returns the original Operation ID, and changing the body under the same key
  returns HTTP 409.
- Permit issuance interrupted after commit returns no usable Permit. Recovery
  checks current authority before returning the original durable Permit.
- The executor preflight checks real ledger state, including revocation and
  UNKNOWN, before any protected effect could be considered.
- Two independent PostgreSQL connection pools recover the same UNKNOWN attempt
  and retain one durable journal event after the original pool closes. This is
  not a two-process crash or real provider recovery test.
- On Linux, a separate local test process commits the UNKNOWN journal and is
  terminated. The surviving process verifies durable state and idempotent
  recovery. No real provider or deployed service is involved.

The demo uses fixture authorities and exercises the HTTP handler in process.
It starts a temporary database and, on Linux, a local test child process.
It performs zero protected actions.

## Still required before protected execution

The development reference includes HTTP admission, PostgreSQL acceptance,
SPIFFE identity, Permit/approval ledger and read-only execution components.
Their local acceptance does not establish production authorization or a
general protected execution service. Historical Draft PRs are not the current
main baseline. The following remain production release gates:

- Consumer ratification and shared generic Go/Python/TypeScript ActionHash fixtures.
- Production mTLS listener, certificate rotation/revocation, and live authoritative Run/Attempt/Decision/ACP/Policy/Approval/Risk adapters.
- Authenticated Guard HTTP endpoint and PostgreSQL operation allocation, restart/lost-ACK recovery and tenant isolation.
- Signed bearer Permit/JTI issuance and independent revocation/policy checks at claim and effect time.
- Independently deployed Trusted Executor PEP with root-constrained, symlink-safe and TOCTOU-resistant filesystem operations.
- Production provider adapter and signed receipt verifier/trust-root distribution, durable UNKNOWN state transition policy, independent effect-time PEP, and two-replica crash-window recovery. The v18 evidence ledger is necessary but does not authorize execution.

**Protected side effects must remain disabled** until the full authorization, execution and recovery path is independently verified. A matching hash, an accepted submission, or a claimed Permit intent alone does not authorize execution.
