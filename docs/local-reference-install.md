# Explicit Guard local reference service (development only)

This command composes the existing bound admission, reviewer evidence, review
API, one-time Permit claim, executor PEP and known-read journal. It is a
**local development reference** for one operator-pinned read of the synthetic
checkout latency metric in an isolated Prometheus. It is not a production
deployment, a general execution API, a policy issuer, or a credential registry.
It does not configure identity providers or automatically approve actions.

## 1. Isolated database and explicit owner migration

Use a fresh TCP loopback PostgreSQL server, a database named
`guard_bound_ci_<decimal>`, and schema `guard_bound`. Do not run this against
any existing state. As the local PostgreSQL administrator create a
non-superuser owner login `guard_local_owner_<suffix>` and the independent
service logins below (all passwords generated locally and stored privately).
The new database and schema must belong to the owner. Revoke PUBLIC TEMPORARY
on the database and all PUBLIC privileges on the schema. All service roles
must be non-superuser, without database/role creation, replication, bypass-RLS
or membership in an elevated role, and must not own the database or schema.

Build the executable from the exact accepted sources with the repository's
pinned Go toolchain:

    go build -trimpath -o local-reference ./cmd/local-reference

Create an owner-private directory (0700) and a regular 0600 DSN file with
an explicit numeric address, e.g. the *shape*
`postgres://guard_local_owner_1:<private-password>@127.0.0.1:15432/guard_bound_ci_1?sslmode=disable`.
Do not use an actual credential in a shell argument, log or manifest. The
owner file is never used by the serving process.

    ./local-reference init /private/guard/owner.dsn

This initializes only a fresh owner-controlled schema with the existing
v1–19 ledger and explicit v20/v21 profile. A repeated initialization is denied.
Log neither the owner DSN nor the contents of private configuration files.
Record the returned catalog pin independently. If initialization fails or is
partial, use a new disposable database and preserve evidence; do not rewrite
migration history or try the command on a shared/production database.

Give each service role only the following grants in the fresh schema; the
suffix is chosen by the operator. All receive USAGE on schema `guard_bound`,
no CREATE and no PUBLIC privileges. There is no default role provisioning.

| Role name prefix | Exact relation privileges |
|---|---|
| guard_bound_writer_ | SELECT, INSERT on guard_action_operations, guard_accepted_submission_snapshots, guard_original_runtime_identities; SELECT guard_schema_migrations; INSERT guard_outbox_events |
| guard_bound_reader_ | SELECT guard_action_operations, guard_accepted_submission_snapshots, guard_original_runtime_identities |
| guard_metrics_approval_writer_ | SELECT, INSERT guard_approval_events |
| guard_metrics_approval_reader_ | SELECT guard_approval_events |
| guard_metrics_issuer_ | SELECT, INSERT guard_permits, guard_permit_authority_evidence; SELECT guard_action_operations, guard_accepted_submission_snapshots |
| guard_metrics_claimer_ | SELECT guard_permits, guard_permit_authority_evidence; SELECT (tenant_id,permit_id,prior_state) guard_permit_revocations; SELECT (tenant_id,operation_id,permit_id,attempt_id,action_hash) guard_operation_unknown_events; UPDATE(state,claimed_at) guard_permits; SELECT, INSERT guard_operation_intents, guard_execution_audit |
| guard_metrics_preflight_ | SELECT guard_permits, guard_permit_authority_evidence, guard_operation_intents, guard_execution_audit, guard_operation_unknown_events, guard_approval_events |
| guard_metrics_result_ | SELECT guard_schema_migrations, guard_operation_intents, guard_permits, guard_permit_authority_evidence, guard_execution_audit, guard_operation_unknown_events; SELECT, INSERT guard_known_read_results; UPDATE(state) guard_operation_intents |

In particular, **do not grant the result role access to the original identity
ledger**. The result profile ties it to the original identity via an FK and
checks the independently pinned catalog. Direct extra readers are denied by the
original identity allowlist. Keep approval, issuer, claimer, preflight and
result roles independent. No role may use ambient administrator credentials.

Deploy the existing `risk-authority` separately in a disposable independent
schema, with the existing signed policy/evaluator and read-only reader contract.
It is not started, granted rights or signed automatically by local-reference.
The existing ACP authority API and Decision/Runtime authority servers must
be actually configured, with the exact original workload binding and live
reviewer/executor credential grants; no test authority is installed by default.

## 2. Frontend configuration and local operation

All configuration is private owner-controlled regular files, mode 0600, in
an owner-private parent directory. Duplicate JSON keys, unknown fields, nonlocal
addresses, ambiguous origins, symlink files and mixed credential modes are
rejected. All listeners and upstream clients are numeric loopback; HTTPS
authority clients pin the server SPIFFE ID and independent CA. For each
listener set `address` (127.0.0.1:port), `server_spiffe`, and
`cert_file`, `key_file`, `ca_file` (the incoming client CA, not server CA).
For each authority endpoint set `origin` (https://127.0.0.1:port), `peer`
(the authority server SPIFFE ID), and those three file paths (outgoing client
certificate and private key, authority server CA).
Each listener has a distinct incoming CA and server SPIFFE URI, with
IP SAN 127.0.0.1. The reviewer certificate identity is
spiffe://<trust-domain>/reviewer/<reviewer>; it proves only possession, not
review permission. Role config is `{"role":"<actual-role>","dsn_file":"<absolute-private-path>"}`.

Top-level fields:

- `schema`: `guard.local-reference.v1`
- `tenant`, `trust_domain`, `runtime_principal` with `subject`, `actor`,
  `workload`, `spiffe` (exact original Runtime binding)
- `reviewer_spiffe`, `reviewer_actor`, `acp_reviewer_issuer_spiffe`
- `writer`, `reader`, `approval_writer`, `approval_reader` role configs
- `runtime`, `decision`, `runtime_execution`, `acp_capability`,
  `acp_reviewer` authority endpoint configs (real independent sources)
- `admission`, `review_evidence`, `approval` listener configs
- optional `metrics` described below; omit for the initial frontend.

    ./local-reference serve /private/guard/frontend.json

This starts three concrete mTLS listeners. READY means sockets initialized with
explicit configuration, not that an upstream grants permission. Admission
is the existing POST /v1/action-submissions. It persists the original identity
and action in the independent ledger. The actual upstream verifiers are
queried on every request; missing or revoked authority fails closed.
The evidence listener is ACP-only POST /internal/v1/reviewer-action-evidence:verify.
The approval listener uses the existing /internal/v1/approvals:query,
:query-operation, :decide, :revoke APIs. Review permission is checked against
the current independent ACP registry rather than a local grant or a header.

After the exact operation is accepted, an authorized local operator explicitly
pins the action hash obtained from the trusted review evidence. Prepare one
pending approval, with an explicit UTC expiry within 3 minutes:

    ./local-reference prepare-review /private/guard/frontend.json OPERATION_UUID ACTION_SHA256 APPROVAL_ID UTC_EXPIRY

This does not approve the action; the reviewer must possess the correct
certificate and current ACP grant for the exact operation/action, and make
the actual review API decision. The independent signed Risk Authority must
also contain the exact allowed decision and current revision.

## 3. Explicit one-time claim and execution

The optional `metrics` object has:

- `pin`: `tenant`, `operation_id`, `action_hash`, `approval_ref`,
  `risk_revision`, `valid_until` (operator-pinned expiry, UTC microseconds,
  at most three minutes; actual shorter approval/risk/evidence lifetimes prevail).
- `issuer`, `claimer`, `preflight`, `result` role configs; `issuer_spiffe`
  (explicit workload identity); `risk`, `credential_registry` authority configs
  (risk reader certificate from the exact tenant namespace).
- `result_catalog_pin` from independent fresh owner initialization.
- `prometheus_origin`: exact http://127.0.0.1:port, fixed provider query only
  `max(checkout_request_latency_seconds)`, fixed read-only capability
  sre.metrics.read version 1.0.0, resource payments, arguments {}.
- `receipt_path`: absolute path inside an owner-private directory, dedicated
  to this attempt only. Do not remove/reset a reserved file after uncertainty.
- `provider_public_key_file` and `provider_signing_key_file`: independently
  pinned Ed25519 public and signing key files (base64 raw bytes, mode 0600,
  distinct files). Neither is accepted from an HTTP caller.
- `executor_spiffe`, `executor` listener config (dedicated fourth incoming
  client CA). The external credential registry must attest the actual leaf,
  root, tenant, tool binding and audience on every PEP check.
- `permit_id`, `attempt_id`: omitted for claim; set exactly from recorded
  claim response for the subsequent explicitly enabled serving configuration.

With the exact metrics pin and approved live authorities, run:

    ./local-reference claim /private/guard/pinned-unclaimed.json

This only issues and atomically claims the existing authorization, returns
exact operation/Permit/attempt IDs and does not dispatch anything. If the
claim response is uncertain, do not retry as a new dispatch. An already
claimed Permit is rejected. Do not change the action hash or create a new
attempt to work around an uncertain result.

Build a new trusted private config containing those exact IDs; stop the
previous local frontend and restart `serve` on the same three origins, with
the fourth executor listener. There is no automatic execution on restart.
An authenticated executor explicitly POSTs **an empty body** to
/internal/v1/local-metrics:execute on the fourth listener. The provider
checks the real PEP before reservation and immediately before the fixed
query; receipt and terminal fact use the existing exact, immutable store.
The same request cannot cause another provider read. An uncertain successful
read's signed receipt can be reconciled via the separate empty POST
/internal/v1/local-metrics:reconcile, with current permission and the original
durable attempt; it never executes the provider. A missing/partial receipt
is not permission to retry.

Runtime reads the exact operation's result at
/internal/v1/known-read-result/<operation-id> on the original admission
listener, using its original mTLS workload binding and independent current
authority rechecks. Signal only the existing Runtime known-read wake hint;
the signal is not a measurement or authorization. ACP independently rechecks
its current OAuth/catalog permission before providing an authorized user result.

The literal local-reference acceptance tests provision real PostgreSQL,
real mTLS and signed Risk Authority and read one actual disposable Prometheus
metric; upstream Runtime/Decision/ACP credential protocol peers used by the
literal process test are controlled fixtures. Separately verify full
cross-repository actual authorities and installed user CLI before declaring
the combined product delivered. This is not production validation.
