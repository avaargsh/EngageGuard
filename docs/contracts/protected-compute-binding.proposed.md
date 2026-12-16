# Protected Compute binding — proposal only

Status: **BLOCKED / owner review required**. No registered capability, HTTP
endpoint, Permit issuance, or execution path is added by this proposal.

CCP owns the normalized request digest and stable operation correlation.
EngageGuard owns its resolved ActionRequest and domain-separated JCS ActionHash.
These digests are not interchangeable. The proposed comparison helper uses
the existing Guard ActionHash function; it never transforms a CCP hash into an
authorization hash.

For owner review, the proposed capability selectors are
`compute.workload.create` and `compute.workload.delete`, version `1.0.0`,
audience `compute-control-panel`. The resource reference follows CCP's existing
owner reference: `agent-runtime/run/<run_id>` or
`sandbox-provider/sandbox-claim/<claim_id>`. The arguments contain exactly
project_id, owner_service, owner_resource_type, owner_resource_id,
caller_subject, operation_kind, request_digest and operation_correlation.
Tenant and Run are bound by the outer resolved action and compared separately.
The original user subject and the authenticated CCP service caller are distinct.
The candidate comparison uses Guard's existing visible ASCII identity rules;
cross-plane support for broader identifiers requires explicit owner agreement.

The expected binding must be independently resolved from trusted CCP/Runtime
and Sandbox authorities, not copied from the caller's ActionRequest. In the
Sandbox case, a trusted source must prove that the claim belongs to the Run.
The candidate helper only compares values; no such remote resolution is wired.
It checks the operation-specific correlation syntax, not proof of its origin.
A matching hash is not proof of current capability registration, contract
digest, credential, approval, policy, risk, Permit issuance or claim.
All existing authorization and effect-time checks remain required.

Before promotion: owner ratification of selectors, exact argument shape and
identity constraints; actual authenticated service contract; binding to the
existing CCP candidate at PR #264 commit 1d28f5438e056efd95a858df61ec8769bac00466;
real two-ledger tests for claim/accept ACK loss, identity drift, revocation
and provider UNKNOWN. No new provider dispatch is authorized by this file.
