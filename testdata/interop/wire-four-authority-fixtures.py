#!/usr/bin/env python3
"""Apply exact pinned test-driver wiring and ACP v2 candidate route in ephemeral CI checkouts."""
import hashlib
import pathlib
import sys

root = pathlib.Path(sys.argv[1]).resolve()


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
patch("acp", acp_path, "73fb2deecf8160f24dfbebec0f46913d1959791f", [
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

# Candidate-only ACP v2 projection; never modify the upstream ACP checkout pin.
patch("acp", "internal/authorityhttp/guard_capability.go", "faa7a252f3e21d98f2ef079b570816020361417a", [
    ("const GuardCapabilitySchema = \"acp.guard-capability.v1\"", "const GuardCapabilitySchema = \"acp.guard-capability.v1\"\n\n// Candidate review-only projection, enabled only by the ephemeral interop fixture.\nconst GuardReviewCapabilityPath = \"/internal/v2/guard-capabilities:verify\"\nconst GuardReviewCapabilitySchema = \"acp.guard-capability.v2\"\n\ntype guardReviewCapabilityReceipt struct {\n\tGuardCapabilityReceipt\n\tSubjectID string `json:\"subject_id\"`\n}\n\nfunc validReviewAdmissionSubject(value string) bool {\n\tif len(value) == 0 || len(value) > 255 {\n\t\treturn false\n\t}\n\tfor _, c := range value {\n\t\tif c < 0x21 || c > 0x7e {\n\t\t\treturn false\n\t\t}\n\t}\n\treturn true\n}"),
    (") (http.Handler, error) {\n\tif nilReaderInterface(reader)", ") (http.Handler, error) {\n\treturn newGuardCapabilityCandidateHandler(reader, publisher, guardPeer, tenant, false)\n}\n\nfunc NewGuardReviewCapabilityCandidateHandler(\n\treader GuardCapabilityReader, publisher *Publisher, guardPeer, tenant string,\n) (http.Handler, error) {\n\treturn newGuardCapabilityCandidateHandler(reader, publisher, guardPeer, tenant, true)\n}\n\nfunc newGuardCapabilityCandidateHandler(\n\treader GuardCapabilityReader, publisher *Publisher, guardPeer, tenant string, review bool,\n) (http.Handler, error) {\n\tpath, schema := GuardCapabilityPath, GuardCapabilitySchema\n\tif review {\n\t\tpath, schema = GuardReviewCapabilityPath, GuardReviewCapabilitySchema\n\t}\n\tif nilReaderInterface(reader)"),
    ("r.URL.Path != GuardCapabilityPath", "r.URL.Path != path"),
    ("json.Unmarshal(raw, &q) != nil || q.Validate() != nil", "json.Unmarshal(raw, &q) != nil || q.SchemaVersion != schema"),
    ("if err != nil || !bytes.Equal(bytes.TrimSpace(raw), canonical) {", "if err != nil || !bytes.Equal(bytes.TrimSpace(raw), canonical) || (review && !bytes.Equal(raw, canonical)) {"),
    ("\t\tctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)", "\t\t// Reuse the existing complete selector and publication validation.\n\t\tq.SchemaVersion = GuardCapabilitySchema\n\t\tif q.Validate() != nil || (review && (q.CapabilityID != \"sre.metrics.read\" || q.CapabilityVersion != \"1.0.0\")) {\n\t\t\tfail(http.StatusBadRequest, \"INVALID_REQUEST\")\n\t\t\treturn\n\t\t}\n\t\tctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)"),
    ("\t\t_ = json.NewEncoder(w).Encode(receipt)", "\t\tif review {\n\t\t\tif !validReviewAdmissionSubject(decoded.Authority.SubjectID) {\n\t\t\t\tfail(http.StatusServiceUnavailable, \"AUTHORITY_UNAVAILABLE\")\n\t\t\t\treturn\n\t\t\t}\n\t\t\treceipt.SchemaVersion = GuardReviewCapabilitySchema\n\t\t\t_ = json.NewEncoder(w).Encode(guardReviewCapabilityReceipt{GuardCapabilityReceipt: receipt, SubjectID: decoded.Authority.SubjectID})\n\t\t\treturn\n\t\t}\n\t\t_ = json.NewEncoder(w).Encode(receipt)"),
])

# Candidate-only ACP v2 projection; never modify the upstream ACP checkout pin.
patch("acp", "cmd/acp-authority-api/main.go", "338a38f7c7431c2d7bdbfbf717b11546d35d80fd", [
    ("\t\t\tprotectedGuard, err := authorityhttp.NewGuardProtectedWorkspaceHandler", "\t\t\treviewGuard, err := authorityhttp.NewGuardReviewCapabilityCandidateHandler(repo, publisher, c.guardPeer, c.tenant)\n\t\t\tif err != nil {\n\t\t\t\treturn err\n\t\t\t}\n\t\t\tprotectedGuard, err := authorityhttp.NewGuardProtectedWorkspaceHandler"),
    ("\t\t\tmux.Handle(authorityhttp.GuardCapabilityPath, readOnlyGuard)", "\t\t\tmux.Handle(authorityhttp.GuardCapabilityPath, readOnlyGuard)\n\t\t\tmux.Handle(authorityhttp.GuardReviewCapabilityPath, reviewGuard)"),
])
