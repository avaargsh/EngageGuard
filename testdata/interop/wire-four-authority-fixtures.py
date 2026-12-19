#!/usr/bin/env python3
"""Apply only pinned interop test-driver and candidate listener wiring; authority implementations come from owner commits."""
import hashlib
import pathlib
import sys

root = pathlib.Path(sys.argv[1]).resolve()

# Fail before fixture wiring if the immutable provider pins lack the actual
# signed Release v2/tool-binding verifier and Guard Review candidate tests.
decision_contract = (root / "decision/internal/decision/acp_publication.go").read_text()
decision_tests = (root / "decision/internal/decision/acp_publication_external_test.go").read_text()
acp_publication_tests = (root / "acp/internal/authorityhttp/publication_test.go").read_text()
acp_review_tests = (root / "acp/internal/authorityhttp/guard_capability_test.go").read_text()
required_contract = (
    '"acp.release-publication.v2"' in decision_contract
    and "validACPToolBindings" in decision_contract
    and "TestVerifyACPCandidateToolBindingRelease" in decision_tests
    and "TestCandidateReleaseToolBinding" in acp_publication_tests
    and "TestGuardReviewCapabilityCandidatesOverMTLS" in acp_review_tests
)
if not required_contract:
    raise SystemExit("pinned ACP/Decision source does not expose the Release v2 and Guard Review candidate contract")
print("SOURCE_PIN_CONTRACT_PASS acp_release_v2=true decision_independent_verifier=true guard_review_capability=true")


def blob_sha(raw):
    return hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()


def patch(repo, path, expected, replacements):
    target = root / repo / path
    original = target.read_bytes()
    if blob_sha(original) != expected:
        raise SystemExit(f"unexpected source blob: {repo}/{path}")
    source = original.decode("utf-8")
    for old, new in replacements:
        if source.count(old) != 1:
            raise SystemExit(f"non-unique anchor: {repo}/{path}: {old!r}")
        source = source.replace(old, new, 1)
    updated = source.encode("utf-8")
    target.write_bytes(updated)
    print(f"COMPOSED_TEST_WIRING {repo}/{path} {expected} -> {blob_sha(updated)}")


prefix = "DECISION_LIVE_GUARD_COMPOSED_"
names = ["EXECUTION_ORIGIN", "EXECUTION_PEER", "EXECUTION_ROOTS", "EXECUTION_CERT",
         "EXECUTION_KEY", "SUBJECT", "ACTOR", "WORKLOAD", "BOUND_CONFIG",
         "EXPECTED_ACP_SUBJECT", "EXPECTED_ACP_ACTOR"]
marker = "GUARD_LIVE_FOUR_AUTHORITY_CANDIDATE_PASS phase="

acp_path = "internal/runtimeinspect/cross_service_process_test.go"
anchor = '\t\t\t\t"DECISION_LIVE_GUARD_COMPOSED_RUNTIME_KEY="+guardSafetyKeyFile)\n'
patch("acp", acp_path, "efb4a042c021b4669dfe6e8463745168320f1090", [
    ('\t\treadAuthority, liveEnv := newLiveExecutionAuthorityReader', '\t\tvar executionReaderRole string\n\t\treadAuthority, liveEnv := newLiveExecutionAuthorityReader'),
    (anchor, anchor + '\t\t\texecutionEnv, role := startGuardExecutionAuthorityCandidate(t, ctx, runtimeDSN, dir, intent.TenantID)\n'
     '\t\t\texecutionReaderRole = role\n'
     '\t\t\tliveEnv = append(liveEnv, executionEnv...)\n'
     '\t\t\tliveEnv = append(liveEnv,\n'
     '\t\t\t\t"DECISION_LIVE_GUARD_COMPOSED_SUBJECT=runtime-guard-transport-subject",\n'
     '\t\t\t\t"DECISION_LIVE_GUARD_COMPOSED_ACTOR=runtime-guard-transport-actor",\n'
     '\t\t\t\t"DECISION_LIVE_GUARD_COMPOSED_EXPECTED_ACP_SUBJECT="+intent.PrincipalSnapshot.SubjectID,\n'
     '\t\t\t\t"DECISION_LIVE_GUARD_COMPOSED_EXPECTED_ACP_ACTOR="+intent.PrincipalSnapshot.ActorID,\n'
     '\t\t\t\t"DECISION_LIVE_GUARD_COMPOSED_WORKLOAD=runtime-guard-test")\n'
     '\t\t\tif config := os.Getenv("ACP_GUARD_BOUND_CONFIG"); config != "" {\n'
     '\t\t\t\tliveEnv = append(liveEnv, "DECISION_LIVE_GUARD_COMPOSED_BOUND_CONFIG="+config)\n'
     '\t\t\t}\n'),
    ("\t\t\t\tvar original int64\n\t\t\t\terr := runtimePool.QueryRow(ctx, `\n\t\t\t\t\tSELECT version FROM runtime_circuit_breakers\n\t\t\t\t\tWHERE scope_kind='RUN' AND scope_id=$1\n\t\t\t\t`, runID).Scan(&original)\n\t\t\t\tif err != nil || original < 1 {\n\t\t\t\t\tpostflightDone <- fmt.Errorf(\"original Runtime breaker unavailable: %w\", err)\n\t\t\t\t\treturn\n\t\t\t\t}\n\t\t\t\tchange, err := runtimePool.Exec(ctx, `\n\t\t\t\t\tUPDATE runtime_circuit_breakers\n\t\t\t\t\tSET version=version+1, updated_at=clock_timestamp()\n\t\t\t\t\tWHERE scope_kind='RUN' AND scope_id=$1 AND version=$2\n\t\t\t\t`, runID, original)\n\t\t\t\tif err != nil || change.RowsAffected() != 1 {\n\t\t\t\t\tpostflightDone <- fmt.Errorf(\"failed isolated breaker CAS: %v\", err)\n\t\t\t\t\treturn\n\t\t\t\t}\n\t\t\t\tif err := os.WriteFile(filepath.Join(syncDir, \"postflight-breaker-changed\"), []byte(runID), 0600); err != nil {\n\t\t\t\t\tpostflightDone <- err\n\t\t\t\t\treturn\n\t\t\t\t}\n\t\t\t\tdeniedErr := waitFile(\"postflight-denied\")\n\t\t\t\t// Even after a test failure, restore only the exact fixture\n\t\t\t\t// value that this controller changed and never overwrite a\n\t\t\t\t// concurrent unrelated breaker generation.\n\t\t\t\trestore, restoreErr := runtimePool.Exec(ctx, `\n\t\t\t\t\tUPDATE runtime_circuit_breakers\n\t\t\t\t\tSET version=$2,updated_at=clock_timestamp()\n\t\t\t\t\tWHERE scope_kind='RUN' AND scope_id=$1 AND version=$3\n\t\t\t\t`, runID, original, original+1)\n\t\t\t\tif restoreErr != nil || restore.RowsAffected() != 1 {\n\t\t\t\t\tpostflightDone <- fmt.Errorf(\"failed isolated breaker cleanup: %v; postflight: %v\", restoreErr, deniedErr)\n\t\t\t\t\treturn\n\t\t\t\t}\n\t\t\t\tif deniedErr != nil {\n\t\t\t\t\tpostflightDone <- deniedErr\n\t\t\t\t\treturn\n\t\t\t\t}\n\t\t\t\tif err := os.WriteFile(filepath.Join(syncDir, \"postflight-restored\"), []byte(runID), 0600); err != nil {\n\t\t\t\t\tpostflightDone <- err\n\t\t\t\t\treturn\n\t\t\t\t}\n", "\t\t\t\t// Reversible ACL fault on the independent reader only. The\n\t\t\t\t// Runtime breaker transition trigger must remain intact.\n\t\t\t\tvar allowed bool\n\t\t\t\tif err := runtimePool.QueryRow(ctx, \"SELECT has_table_privilege($1,'public.runtime_current_attempts','SELECT')\", executionReaderRole).Scan(&allowed); err != nil || !allowed {\n\t\t\t\t\tpostflightDone <- fmt.Errorf(\"missing initial execution reader SELECT: %v\", err)\n\t\t\t\t\treturn\n\t\t\t\t}\n\t\t\t\tif _, err := runtimePool.Exec(ctx, \"REVOKE SELECT ON public.runtime_current_attempts FROM \"+executionReaderRole); err != nil {\n\t\t\t\t\tpostflightDone <- fmt.Errorf(\"isolated reader revoke: %w\", err)\n\t\t\t\t\treturn\n\t\t\t\t}\n\t\t\t\tfaultErr := func() error {\n\t\t\t\t\tif err := runtimePool.QueryRow(ctx, \"SELECT has_table_privilege($1,'public.runtime_current_attempts','SELECT')\", executionReaderRole).Scan(&allowed); err != nil || allowed {\n\t\t\t\t\t\treturn fmt.Errorf(\"execution reader SELECT not revoked: %v\", err)\n\t\t\t\t\t}\n\t\t\t\t\tif err := os.WriteFile(filepath.Join(syncDir, \"postflight-execution-acl-revoked\"), []byte(runID), 0600); err != nil {\n\t\t\t\t\t\treturn err\n\t\t\t\t\t}\n\t\t\t\t\treturn waitFile(\"postflight-denied\")\n\t\t\t\t}()\n\t\t\t\tcleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 10*time.Second)\n\t\t\t\t_, restoreErr := runtimePool.Exec(cleanupCtx, \"GRANT SELECT ON public.runtime_current_attempts TO \"+executionReaderRole)\n\t\t\t\tif restoreErr == nil {\n\t\t\t\t\trestoreErr = runtimePool.QueryRow(cleanupCtx, \"SELECT has_table_privilege($1,'public.runtime_current_attempts','SELECT')\", executionReaderRole).Scan(&allowed)\n\t\t\t\t}\n\t\t\t\tcleanupCancel()\n\t\t\t\tif restoreErr != nil || !allowed || faultErr != nil {\n\t\t\t\t\tpostflightDone <- fmt.Errorf(\"isolated ACL restore: %v allowed=%v; postflight: %v\", restoreErr, allowed, faultErr)\n\t\t\t\t\treturn\n\t\t\t\t}\n\t\t\t\tif err := os.WriteFile(filepath.Join(syncDir, \"postflight-restored\"), []byte(runID), 0600); err != nil {\n\t\t\t\t\tpostflightDone <- err\n\t\t\t\t\treturn\n\t\t\t\t}\n"),
    ('real ComposedRunVerifier verified three authorities on same-Run ', marker + 'verified run='),
    ('real ComposedRunVerifier denied live postflight breaker drift same-Run ', marker + 'postflight run='),
    ('real ComposedRunVerifier denied revoked source same-Run ', marker + 'revoked run='),
    ('missing independently authenticated triple-authority and postflight breaker-denial evidence',
     'missing independently authenticated four-authority and postflight ACL-denial evidence'),
])

runtime_path = "internal/store/postgres/decision_checkpoint_temporal_e2e_test.go"
anchor = '\t\t\t"DECISION_LIVE_GUARD_COMPOSED_SYNC_DIR",\n'
patch("runtime-api", runtime_path, "8ccdb4cd960ca4028c3359713a3e2912f8a2327f", [
    (anchor, anchor + "".join('\t\t\t"' + prefix + name + '",\n' for name in names)),
])


# The expanded verified/postflight/revoked test driver performs additional
# real mTLS and database probes before Decision publishes source-revoked.
# Allow the pinned disposable Runtime test to wait for that actual marker;
# the enclosing context, denial assertion and subprocess PASS remain required.
patch("runtime-api", "internal/store/postgres/decision_continuation_live_worker_test.go",
      "c8495cbcc7406e0a5c549ea1201f75ae868c28b8", [
    ('waitContinuationFixture(t, ctx, filepath.Join(dir, "source-revoked"), 15*time.Second)',
     'waitContinuationFixture(t, ctx, filepath.Join(dir, "source-revoked"), 90*time.Second)'),
])

decision_path = "internal/evidenceauthority/external_live_decision_test.go"
anchor = '\t\t\t\t\t"ACP_ROOTS", "ACP_CERT", "ACP_KEY", "SYNC_DIR",\n'
patch("decision", decision_path, "e98fc4693858f7c2960d00ef58b895f770141870", [
    (anchor, anchor + '\t\t\t\t\t"EXECUTION_ORIGIN", "EXECUTION_PEER", "EXECUTION_ROOTS", "EXECUTION_CERT", "EXECUTION_KEY",\n'
     '\t\t\t\t\t"SUBJECT", "ACTOR", "WORKLOAD", "BOUND_CONFIG",\n'
     '\t\t\t\t\t"EXPECTED_ACP_SUBJECT", "EXPECTED_ACP_ACTOR",\n'),
    ('real ComposedRunVerifier verified three authorities on same-Run ', marker + 'verified run='),
    ('real ComposedRunVerifier denied live postflight breaker drift same-Run ', marker + 'postflight run='),
    ('real ComposedRunVerifier denied revoked source same-Run ', marker + 'revoked run='),
    ('real independent three-source Guard composition failed', 'real independent four-source Guard composition failed'),
    ('actual triple-authority Guard evidence:', 'actual four-authority Guard evidence:'),
])


# Current ACP exposes reviewer permission and action evidence separately.
# Do not synthesize removed ReviewCapability endpoints in the disposable test process.

# Mount the current ACP owner candidate endpoints only in the disposable test process.

patch("acp", "cmd/acp-authority-api/main.go", "927aaeb717eaab59e3801192b351968d0ef2ef5c", [
    ("\t\t\tprotectedGuard, err := authorityhttp.NewGuardProtectedWorkspaceHandler", "\t\t\treviewGuard, err := authorityhttp.NewGuardReviewCapabilityCandidateHandler(repo, publisher, c.guardPeer, c.tenant)\n\t\t\tif err != nil {\n\t\t\t\treturn err\n\t\t\t}\n\t\t\tprotectedGuard, err := authorityhttp.NewGuardProtectedWorkspaceHandler"),
    ("\t\t\tmux.Handle(authorityhttp.GuardCapabilityPath, readOnlyGuard)", "\t\t\tmux.Handle(authorityhttp.GuardCapabilityPath, readOnlyGuard)\n\t\t\tmux.Handle(authorityhttp.GuardReviewCapabilityPath, reviewGuard)"),
    ("\t\t\tprotectedGuard, err := authorityhttp.NewGuardProtectedWorkspaceHandler", "\t\t\tboundReviewGuard, err := authorityhttp.NewGuardBoundReviewCapabilityCandidateHandler(repo, publisher, c.guardPeer, c.tenant)\n\t\t\tif err != nil {\n\t\t\t\treturn err\n\t\t\t}\n\t\t\tprotectedGuard, err := authorityhttp.NewGuardProtectedWorkspaceHandler"),
    ("\t\t\tmux.Handle(authorityhttp.GuardReviewCapabilityPath, reviewGuard)", "\t\t\tmux.Handle(authorityhttp.GuardReviewCapabilityPath, reviewGuard)\n\t\t\tmux.Handle(authorityhttp.GuardBoundReviewCapabilityPath, boundReviewGuard)"),
])

# Provision explicit test-only signed bindings; this is not an executor registry.

patch("acp", "internal/runtimeinspect/live_execution_authority_test.go", "6789c40e24e53885334e65360f70720e6f6a318d", [
    ("SchemaVersion: \"acp.release-publication.v1\", TenantID: target.TenantID", "SchemaVersion: \"acp.release-publication.v2\", TenantID: target.TenantID"),
    ("\t\t\tEffectClass:  \"read_only\", Idempotency: \"safe\", TenantScoped: true,\n\t\t})", "\t\t\tEffectClass:  \"read_only\", Idempotency: \"safe\", TenantScoped: true,\n\t\t})\n\t\tconfig.ToolBindings = append(config.ToolBindings, authorityhttp.ReleaseToolBinding{\n\t\t\tSchemaVersion: \"acp.tool-binding.v1\", CapabilityID: id, CapabilityVersion: \"1.0.0\",\n\t\t\tToolID: \"fixture-\"+id, ToolVersion: \"1.0.0\", Audience: \"fixture-sre-executor\",\n\t\t})"),
])
