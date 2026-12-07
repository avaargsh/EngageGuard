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

# Candidate release binding projection, not a production endpoint.
patch("acp", "internal/authorityhttp/publication.go", "acb353ef8196c2bdf88dfcc0b24363fb38c902c8", [
    ("\tCapabilities   []CapabilityContract `json:\"capabilities\"`", "\tCapabilities   []CapabilityContract `json:\"capabilities\"`\n\tToolBindings   []ReleaseToolBinding  `json:\"tool_bindings,omitempty\"`"),
    ("type CapabilityContract struct {", "// ReleaseToolBinding describes one immutable, operator-provisioned tool\n// selection. It is not proof of a live executor, permission or an effect.\ntype ReleaseToolBinding struct {\n\tSchemaVersion     string `json:\"schema_version\"`\n\tCapabilityID      string `json:\"capability_id\"`\n\tCapabilityVersion string `json:\"capability_version\"`\n\tToolID            string `json:\"tool_id\"`\n\tToolVersion       string `json:\"tool_version\"`\n\tAudience          string `json:\"audience\"`\n}\n\nfunc validReleaseToolBindings(c ReleaseConfig) bool {\n\tif c.SchemaVersion == \"acp.release-publication.v1\" {\n\t\treturn c.ToolBindings == nil\n\t}\n\tif c.SchemaVersion != \"acp.release-publication.v2\" || len(c.ToolBindings) != len(c.Capabilities) || len(c.ToolBindings) == 0 {\n\t\treturn false\n\t}\n\tfor i, binding := range c.ToolBindings {\n\t\tcapability := c.Capabilities[i]\n\t\tif binding.SchemaVersion != \"acp.tool-binding.v1\" ||\n\t\t\tbinding.CapabilityID != capability.ID || binding.CapabilityVersion != capability.Version ||\n\t\t\t!publicationID.MatchString(binding.ToolID) || !publicationVersion.MatchString(binding.ToolVersion) ||\n\t\t\t!publicationID.MatchString(binding.Audience) {\n\t\t\treturn false\n\t\t}\n\t}\n\treturn true\n}\n\nfunc releaseToolBinding(c ReleaseConfig, capabilityID, version string) (string, string, error) {\n\tif c.SchemaVersion != \"acp.release-publication.v2\" || !validReleaseToolBindings(c) {\n\t\treturn \"\", \"\", ErrPublicationDenied\n\t}\n\tfor _, b := range c.ToolBindings {\n\t\tif b.CapabilityID == capabilityID && b.CapabilityVersion == version {\n\t\t\traw, err := json.Marshal(b)\n\t\t\tif err != nil {\n\t\t\t\treturn \"\", \"\", ErrPublicationUnavailable\n\t\t\t}\n\t\t\treturn sha256Hex(raw), b.Audience, nil\n\t\t}\n\t}\n\treturn \"\", \"\", ErrPublicationDenied\n}\n\ntype CapabilityContract struct {"),
    ("if c.SchemaVersion != \"acp.release-publication.v1\" ||\n\t\tc.TenantID", "if !validReleaseToolBindings(c) ||\n\t\tc.TenantID"),
])

# Candidate release binding projection, not a production endpoint.
patch("decision", "internal/decision/acp_publication.go", "5172426620f670c5e7ed38e71add800543fd06fb", [
    ("\tCapabilities   []acpReleaseContract `json:\"capabilities\"`", "\tCapabilities   []acpReleaseContract `json:\"capabilities\"`\n\tToolBindings   []acpToolBinding      `json:\"tool_bindings,omitempty\"`"),
    ("type acpRelease struct {", "// Independently validate the signed candidate release binding shape; Decision\n// does not interpret it as authority to call an executor.\ntype acpToolBinding struct {\n\tSchemaVersion     string `json:\"schema_version\"`\n\tCapabilityID      string `json:\"capability_id\"`\n\tCapabilityVersion string `json:\"capability_version\"`\n\tToolID            string `json:\"tool_id\"`\n\tToolVersion       string `json:\"tool_version\"`\n\tAudience          string `json:\"audience\"`\n}\n\nfunc validACPToolBindings(release acpRelease) bool {\n\tif release.SchemaVersion == \"acp.release-publication.v1\" {\n\t\treturn release.ToolBindings == nil\n\t}\n\tif release.SchemaVersion != \"acp.release-publication.v2\" || len(release.ToolBindings) != len(release.Capabilities) || len(release.ToolBindings) == 0 {\n\t\treturn false\n\t}\n\tfor i, binding := range release.ToolBindings {\n\t\tcapability := release.Capabilities[i]\n\t\tif binding.SchemaVersion != \"acp.tool-binding.v1\" ||\n\t\t\tbinding.CapabilityID != capability.ID || binding.CapabilityVersion != capability.Version ||\n\t\t\t!nameRe.MatchString(binding.ToolID) || !semverRe.MatchString(binding.ToolVersion) ||\n\t\t\t!nameRe.MatchString(binding.Audience) {\n\t\t\treturn false\n\t\t}\n\t}\n\treturn true\n}\n\ntype acpRelease struct {"),
    ("release.SchemaVersion != \"acp.release-publication.v1\" ||", "!validACPToolBindings(release) ||"),
])

# Candidate release binding projection, not a production endpoint.
patch("acp", "internal/runtimeinspect/live_execution_authority_test.go", "b9f662e4db564657855c2da0b1e1a65709faaeea", [
    ("SchemaVersion: \"acp.release-publication.v1\", TenantID: target.TenantID", "SchemaVersion: \"acp.release-publication.v2\", TenantID: target.TenantID"),
    ("\t\t\tEffectClass:  \"read_only\", Idempotency: \"safe\", TenantScoped: true,\n\t\t})", "\t\t\tEffectClass:  \"read_only\", Idempotency: \"safe\", TenantScoped: true,\n\t\t})\n\t\tconfig.ToolBindings = append(config.ToolBindings, authorityhttp.ReleaseToolBinding{\n\t\t\tSchemaVersion: \"acp.tool-binding.v1\", CapabilityID: id, CapabilityVersion: \"1.0.0\",\n\t\t\tToolID: \"fixture-\"+id, ToolVersion: \"1.0.0\", Audience: \"fixture-sre-executor\",\n\t\t})"),
])

# Candidate release binding projection, not a production endpoint.
patch("acp", "internal/authorityhttp/guard_capability.go", "3ebfd6d718b8c88f2790e5cee4eeb17ca4912814", [
    ("const GuardReviewCapabilitySchema = \"acp.guard-capability.v2\"", "const GuardReviewCapabilitySchema = \"acp.guard-capability.v2\"\nconst GuardBoundReviewCapabilityPath = \"/internal/v3/guard-capabilities:verify\"\nconst GuardBoundReviewCapabilitySchema = \"acp.guard-capability.v3\""),
    ("func validReviewAdmissionSubject(value string) bool {", "type guardBoundReviewCapabilityReceipt struct {\n\tguardReviewCapabilityReceipt\n\tToolBindingDigest string `json:\"tool_binding_digest\"`\n\tAudience          string `json:\"audience\"`\n}\n\nfunc validReviewAdmissionSubject(value string) bool {"),
    ("config.SchemaVersion != \"acp.release-publication.v1\"", "!validReleaseToolBindings(config)"),
    ("guardPeer, tenant, false)", "guardPeer, tenant, false, false)"),
    ("guardPeer, tenant, true)", "guardPeer, tenant, true, false)"),
    ("func newGuardCapabilityCandidateHandler(", "func NewGuardBoundReviewCapabilityCandidateHandler(\n\treader GuardCapabilityReader, publisher *Publisher, guardPeer, tenant string,\n) (http.Handler, error) {\n\treturn newGuardCapabilityCandidateHandler(reader, publisher, guardPeer, tenant, true, true)\n}\n\nfunc newGuardCapabilityCandidateHandler("),
    ("guardPeer, tenant string, review bool,", "guardPeer, tenant string, review, bound bool,"),
    ("\tif review {\n\t\tpath, schema = GuardReviewCapabilityPath, GuardReviewCapabilitySchema\n\t}", "\tif bound {\n\t\tpath, schema = GuardBoundReviewCapabilityPath, GuardBoundReviewCapabilitySchema\n\t} else if review {\n\t\tpath, schema = GuardReviewCapabilityPath, GuardReviewCapabilitySchema\n\t}"),
    ("\t\t\treceipt.SchemaVersion = GuardReviewCapabilitySchema\n\t\t\t_ = json.NewEncoder(w).Encode(guardReviewCapabilityReceipt{GuardCapabilityReceipt: receipt, SubjectID: decoded.Authority.SubjectID})", "\t\t\treceipt.SchemaVersion = schema\n\t\t\tobserved := guardReviewCapabilityReceipt{GuardCapabilityReceipt: receipt, SubjectID: decoded.Authority.SubjectID}\n\t\t\tif bound {\n\t\t\t\tconfig, err := decodeRelease(decoded.CapabilityContent)\n\t\t\t\tif err != nil {\n\t\t\t\t\tfail(http.StatusServiceUnavailable, \"AUTHORITY_UNAVAILABLE\")\n\t\t\t\t\treturn\n\t\t\t\t}\n\t\t\t\tdigest, audience, err := releaseToolBinding(config, q.CapabilityID, q.CapabilityVersion)\n\t\t\t\tif err != nil {\n\t\t\t\t\tfail(http.StatusForbidden, \"CAPABILITY_DENIED\")\n\t\t\t\t\treturn\n\t\t\t\t}\n\t\t\t\t_ = json.NewEncoder(w).Encode(guardBoundReviewCapabilityReceipt{guardReviewCapabilityReceipt: observed, ToolBindingDigest: digest, Audience: audience})\n\t\t\t\treturn\n\t\t\t}\n\t\t\t_ = json.NewEncoder(w).Encode(observed)"),
])

# Candidate release binding projection, not a production endpoint.
patch("acp", "cmd/acp-authority-api/main.go", "49fa775da91011a9fbc6f5b60f3e3c34bcf8fdb3", [
    ("\t\t\tprotectedGuard, err := authorityhttp.NewGuardProtectedWorkspaceHandler", "\t\t\tboundReviewGuard, err := authorityhttp.NewGuardBoundReviewCapabilityCandidateHandler(repo, publisher, c.guardPeer, c.tenant)\n\t\t\tif err != nil {\n\t\t\t\treturn err\n\t\t\t}\n\t\t\tprotectedGuard, err := authorityhttp.NewGuardProtectedWorkspaceHandler"),
    ("\t\t\tmux.Handle(authorityhttp.GuardReviewCapabilityPath, reviewGuard)", "\t\t\tmux.Handle(authorityhttp.GuardReviewCapabilityPath, reviewGuard)\n\t\t\tmux.Handle(authorityhttp.GuardBoundReviewCapabilityPath, boundReviewGuard)"),
])

patch("acp", "internal/authorityhttp/publication_test.go", "b51166b63fe9c338b3cbe6248dfded31b3561e84", [
    ("func TestPublishExactReleaseContentAndRejectTamper", "func TestCandidateReleaseToolBinding(t *testing.T) {\n\tcapability := CapabilityContract{ID: \"sre.metrics.read\", Version: \"1.0.0\"}\n\tbinding := ReleaseToolBinding{\n\t\tSchemaVersion: \"acp.tool-binding.v1\", CapabilityID: capability.ID, CapabilityVersion: capability.Version,\n\t\tToolID: \"fixture-sre.metrics.read\", ToolVersion: \"1.0.0\", Audience: \"fixture-sre-executor\",\n\t}\n\tconfig := ReleaseConfig{SchemaVersion: \"acp.release-publication.v2\", Capabilities: []CapabilityContract{capability}, ToolBindings: []ReleaseToolBinding{binding}}\n\tconst canonical = `{\"schema_version\":\"acp.tool-binding.v1\",\"capability_id\":\"sre.metrics.read\",\"capability_version\":\"1.0.0\",\"tool_id\":\"fixture-sre.metrics.read\",\"tool_version\":\"1.0.0\",\"audience\":\"fixture-sre-executor\"}`\n\texpected := sha256.Sum256([]byte(canonical))\n\tdigest, audience, err := releaseToolBinding(config, capability.ID, capability.Version)\n\tif err != nil || digest != hex.EncodeToString(expected[:]) || audience != binding.Audience {\n\t\tt.Fatalf(\"did not derive exact tuple digest: %v\", err)\n\t}\n\tif _, _, err := releaseToolBinding(config, \"sre.logs.read\", \"1.0.0\"); !errors.Is(err, ErrPublicationDenied) {\n\t\tt.Fatalf(\"foreign selector accepted: %v\", err)\n\t}\n\tchanged := config\n\tchanged.ToolBindings = append([]ReleaseToolBinding(nil), config.ToolBindings...)\n\tchanged.ToolBindings[0].Audience = \"fixture-other-executor\"\n\tother, _, err := releaseToolBinding(changed, capability.ID, capability.Version)\n\tif err != nil || other == digest {\n\t\tt.Fatal(\"audience was not bound to tool tuple digest\")\n\t}\n\tfor _, tc := range []struct {\n\t\tname string\n\t\tmutate func(*ReleaseConfig)\n\t}{\n\t\t{\"legacy-with-binding\", func(c *ReleaseConfig) { c.SchemaVersion = \"acp.release-publication.v1\" }},\n\t\t{\"unknown-schema\", func(c *ReleaseConfig) { c.SchemaVersion = \"acp.release-publication.v3\" }},\n\t\t{\"missing\", func(c *ReleaseConfig) { c.ToolBindings = nil }},\n\t\t{\"duplicate\", func(c *ReleaseConfig) { c.ToolBindings = append(c.ToolBindings, c.ToolBindings[0]) }},\n\t\t{\"wrong-capability\", func(c *ReleaseConfig) { c.ToolBindings[0].CapabilityID = \"sre.logs.read\" }},\n\t\t{\"wrong-version\", func(c *ReleaseConfig) { c.ToolBindings[0].CapabilityVersion = \"2.0.0\" }},\n\t\t{\"bad-tool\", func(c *ReleaseConfig) { c.ToolBindings[0].ToolID = \"\" }},\n\t\t{\"bad-audience\", func(c *ReleaseConfig) { c.ToolBindings[0].Audience = \"other audience\" }},\n\t\t{\"bad-binding-schema\", func(c *ReleaseConfig) { c.ToolBindings[0].SchemaVersion = \"acp.tool-binding.v2\" }},\n\t} {\n\t\tt.Run(tc.name, func(t *testing.T) {\n\t\t\tc := config\n\t\t\tc.ToolBindings = append([]ReleaseToolBinding(nil), config.ToolBindings...)\n\t\t\ttc.mutate(&c)\n\t\t\tif validReleaseToolBindings(c) {\n\t\t\t\tt.Fatal(\"invalid release binding was accepted\")\n\t\t\t}\n\t\t\tif got, aud, err := releaseToolBinding(c, capability.ID, capability.Version); err == nil || got != \"\" || aud != \"\" {\n\t\t\t\tt.Fatal(\"invalid release produced receipt values\")\n\t\t\t}\n\t\t})\n\t}\n\tlegacy := config\n\tlegacy.SchemaVersion = \"acp.release-publication.v1\"\n\tlegacy.ToolBindings = nil\n\tif !validReleaseToolBindings(legacy) {\n\t\tt.Fatal(\"legacy release shape changed\")\n\t}\n\tif got, aud, err := releaseToolBinding(legacy, capability.ID, capability.Version); err == nil || got != \"\" || aud != \"\" {\n\t\tt.Fatal(\"legacy release must not supply review binding\")\n\t}\n\tt.Log(\"ACP_CANDIDATE_RELEASE_TOOL_BINDING_PASS exact_tuple=true legacy_no_binding=true invalid_denied=true executor=not_verified\")\n}\n\nfunc TestPublishExactReleaseContentAndRejectTamper"),
])

patch("decision", "internal/decision/acp_publication_external_test.go", "e891defd33ebc972c1277ed8f25ec8d0ac8aeb1c", [
    ("// This test driver is invoked by the ACP real issuer", "func TestCandidateACPToolBinding(t *testing.T) {\n\tcapability := acpReleaseContract{ID: \"sre.metrics.read\", Version: \"1.0.0\"}\n\tbinding := acpToolBinding{\n\t\tSchemaVersion: \"acp.tool-binding.v1\", CapabilityID: capability.ID, CapabilityVersion: capability.Version,\n\t\tToolID: \"fixture-sre.metrics.read\", ToolVersion: \"1.0.0\", Audience: \"fixture-sre-executor\",\n\t}\n\trelease := acpRelease{SchemaVersion: \"acp.release-publication.v2\", Capabilities: []acpReleaseContract{capability}, ToolBindings: []acpToolBinding{binding}}\n\tif !validACPToolBindings(release) {\n\t\tt.Fatal(\"valid release binding denied\")\n\t}\n\tfor _, tc := range []struct {\n\t\tname string\n\t\tmutate func(*acpRelease)\n\t}{\n\t\t{\"legacy-with-binding\", func(c *acpRelease) { c.SchemaVersion = \"acp.release-publication.v1\" }},\n\t\t{\"missing\", func(c *acpRelease) { c.ToolBindings = nil }},\n\t\t{\"duplicate\", func(c *acpRelease) { c.ToolBindings = append(c.ToolBindings, c.ToolBindings[0]) }},\n\t\t{\"wrong-capability\", func(c *acpRelease) { c.ToolBindings[0].CapabilityID = \"sre.logs.read\" }},\n\t\t{\"wrong-version\", func(c *acpRelease) { c.ToolBindings[0].CapabilityVersion = \"2.0.0\" }},\n\t\t{\"bad-tool\", func(c *acpRelease) { c.ToolBindings[0].ToolID = \"\" }},\n\t\t{\"bad-audience\", func(c *acpRelease) { c.ToolBindings[0].Audience = \"other audience\" }},\n\t\t{\"bad-binding-schema\", func(c *acpRelease) { c.ToolBindings[0].SchemaVersion = \"acp.tool-binding.v2\" }},\n\t} {\n\t\tt.Run(tc.name, func(t *testing.T) {\n\t\t\tc := release\n\t\t\tc.ToolBindings = append([]acpToolBinding(nil), release.ToolBindings...)\n\t\t\ttc.mutate(&c)\n\t\t\tif validACPToolBindings(c) {\n\t\t\t\tt.Fatal(\"invalid binding accepted\")\n\t\t\t}\n\t\t})\n\t}\n\tlegacy := release\n\tlegacy.SchemaVersion = \"acp.release-publication.v1\"\n\tlegacy.ToolBindings = nil\n\tif !validACPToolBindings(legacy) {\n\t\tt.Fatal(\"legacy release shape changed\")\n\t}\n\tt.Log(\"DECISION_CANDIDATE_RELEASE_TOOL_BINDING_PASS independent_validation=true invalid_denied=true\")\n}\n\n// This test driver is invoked by the ACP real issuer"),
])
