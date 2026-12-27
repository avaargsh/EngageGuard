# Using the implemented primitives

These examples run the exported functions in `internal/action` through `go test` from this module. The repository also includes the separate `cmd/local-reference` and `cmd/risk-authority` programs. See the [local reference installation guide](local-reference-install.md) for their explicitly provisioned development workflow. These examples do not start either program or grant execution authority.

`go test` runs each example in the package directory and compares its stdout with the `// Output:` block. A mismatch fails the test. When the lines match, the verbose log shows `PASS` and does not echo the stdout. The stdout below is the text that run accepted.

## Command

From the repository root:

```text
go test ./internal/... -run Example -v
```

## What each example demonstrates

The caller body shared by the submission examples is the compact JSON in `usageSubmission` in `internal/action/submission_example_test.go`. Its `plan_hash` is 64 `a` characters. `SubmissionDigest` hashes those exact bytes.

| Example | File | What it does |
| --- | --- | --- |
| `ExampleParseActionSubmission` | `internal/action/submission_example_test.go` | `ParseActionSubmission` accepts that caller JSON and the example prints the schema, run id, capability id and version, and resource ref. |
| `ExampleValidateSubmissionKey` | `internal/action/submission_example_test.go` | `ValidateSubmissionKey` accepts the Idempotency-Key `run-1:step.2`. |
| `ExampleSubmissionDigest` | `internal/action/submission_example_test.go` | `SubmissionDigest` returns the SHA-256 of `engageguard/submission-bytes/v1`, a zero byte, and the exact caller bytes. |
| `ExampleParseActionSubmission_rejectsContractSHA256` | `internal/action/submission_example_test.go` | The same body with `contract_sha256` added inside `capability` is rejected. |
| `ExampleActionHash` | `internal/action/request_example_test.go` | `ActionHash` canonicalizes a resolved `ActionRequest` with RFC 8785 JCS and returns the `engageguard/action-hash/v1` digest. The same arguments with keys swapped produce the same digest. `ApprovalMatchesActionHash` then compares that digest with the struct. |
| `ExampleHash` | `internal/action/action_example_test.go` | `Hash` reads the `base` vector in `testdata/workspace-actionhash-v01.json` and prints its digest. This is the historical fixed-shape WorkspaceWrite v0.1 compatibility vector. |

`ExampleActionHash` builds the resolved value in the test. It uses the same field values as `docs/contracts/resolved-action-v1-vectors.json`. Guard must fill tenant, subject, actor, workload, operation id, contract digest, tool binding, policy, and audience from trusted state. The example does that filling itself so the hash function can run.

## Sample output

This is the log of `go test ./internal/... -run Example -v` on this tree. The first invocation also printed `go: downloading` lines for existing module dependencies before this log. A later invocation of the same command printed `(cached)` in place of the timings.

```text
testing: warning: no tests to run
PASS
ok  	github.com/avaargsh/EngageGuard/internal/acceptance/postgres	0.005s [no tests to run]
=== RUN   ExampleHash
--- PASS: ExampleHash (0.00s)
=== RUN   ExampleActionHash
--- PASS: ExampleActionHash (0.00s)
=== RUN   ExampleParseActionSubmission
--- PASS: ExampleParseActionSubmission (0.00s)
=== RUN   ExampleValidateSubmissionKey
--- PASS: ExampleValidateSubmissionKey (0.00s)
=== RUN   ExampleSubmissionDigest
--- PASS: ExampleSubmissionDigest (0.00s)
=== RUN   ExampleParseActionSubmission_rejectsContractSHA256
--- PASS: ExampleParseActionSubmission_rejectsContractSHA256 (0.00s)
PASS
ok  	github.com/avaargsh/EngageGuard/internal/action	0.004s
testing: warning: no tests to run
PASS
ok  	github.com/avaargsh/EngageGuard/internal/admission	0.004s [no tests to run]
testing: warning: no tests to run
PASS
ok  	github.com/avaargsh/EngageGuard/internal/executorpep	0.004s [no tests to run]
```

Stdout accepted by that run:

`ExampleParseActionSubmission`

```text
action-submission.v1
run-1
workspace.write
1.0.0
workspace-1
```

`ExampleValidateSubmissionKey`

```text
run-1:step.2
valid
```

`ExampleSubmissionDigest`

```text
257f3c8c6928b172e506a186257c9690ac45d1c1408be0caee2daf649e73f269
```

`ExampleParseActionSubmission_rejectsContractSHA256`

```text
unknown or noncanonical capability field "contract_sha256"
```

`ExampleActionHash`

```text
28945383c733a9e23d0009f60a59a519fcd090e07ddaa1e95273d94107ad65e1
28945383c733a9e23d0009f60a59a519fcd090e07ddaa1e95273d94107ad65e1
true
```

The first line is the action digest. The second line is the digest after the argument keys are swapped. `true` means `ApprovalMatchesActionHash` found the same digest on that struct.

`ExampleHash`

```text
base
5dbeace589dcd3578e124aa8a90959e394822872bd973f41a36f88226681fa8f
```

## Canonical bytes are not an exported result

`ActionHash` and `Hash` apply RFC 8785 JCS and return the hex digest. The canonical byte string is not returned. `canonicalJSONObject` and `canonicalJSON` are unexported, so these examples do not print it.

`ExampleActionHash` shows the exported effect of that canonicalization: two argument objects that differ only in key order produce one digest. The canonical JSON for that resolved request is recorded in `docs/contracts/resolved-action-v1-vectors.json`. The canonical JSON for the WorkspaceWrite v0.1 `base` vector is recorded in `testdata/workspace-actionhash-v01.json`. `ExampleHash` checks its digest against that fixture and prints the digest.

## What this is NOT

These examples do not perform protected execution, do not run a Trusted Executor, and do not start a production server. A matching hash, a parsed submission, or `ApprovalMatchesActionHash` printing `true` does not authorize a side effect. `SubmissionDigest` is a replay fingerprint of the caller bytes. It is not an approval hash. `ValidateSubmissionKey` checks key syntax. It does not allocate an operation id or record a replay.

The README section "Still required before protected execution" remains the release boundary. These examples do not supply any of the following:

- Consumer ratification and shared generic Go/Python/TypeScript ActionHash fixtures.
- A production mTLS listener, certificate rotation or revocation, or an authoritative RunVerifier.
- A PostgreSQL unique idempotency index, restart and lost-ACK recovery, or tenant isolation.
- A trusted policy or revocation source, an approval workflow, or signed one-time Permit issuance.
- A Trusted Executor with root-constrained filesystem operations.
- A durable Operation Journal, UNKNOWN reconciliation, or crash-window recovery.

Protected side effects stay disabled until that authorization, execution, and recovery path is independently verified.
