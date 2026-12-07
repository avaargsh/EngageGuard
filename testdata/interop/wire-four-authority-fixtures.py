#!/usr/bin/env python3
"""Apply only exact pinned test-driver wiring in ephemeral CI checkouts."""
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
         "EXECUTION_KEY", "SUBJECT", "ACTOR", "WORKLOAD"]
marker = "GUARD_LIVE_FOUR_AUTHORITY_CANDIDATE_PASS phase="

acp_path = "internal/runtimeinspect/cross_service_process_test.go"
anchor = '\t\t\t\t"DECISION_LIVE_GUARD_COMPOSED_RUNTIME_KEY="+guardSafetyKeyFile)\n'
patch("acp", acp_path, "73fb2deecf8160f24dfbebec0f46913d1959791f", [
    (anchor, anchor + '\t\t\tliveEnv = append(liveEnv, startGuardExecutionAuthorityCandidate(t, ctx, runtimeDSN, dir, intent.TenantID)...)\n'
     '\t\t\tliveEnv = append(liveEnv,\n'
     '\t\t\t\t"DECISION_LIVE_GUARD_COMPOSED_SUBJECT="+intent.PrincipalSnapshot.SubjectID,\n'
     '\t\t\t\t"DECISION_LIVE_GUARD_COMPOSED_ACTOR="+intent.PrincipalSnapshot.ActorID,\n'
     '\t\t\t\t"DECISION_LIVE_GUARD_COMPOSED_WORKLOAD=runtime-guard-test")\n'),
    ('real ComposedRunVerifier verified three authorities on same-Run ', marker + 'verified run='),
    ('real ComposedRunVerifier denied live postflight breaker drift same-Run ', marker + 'postflight run='),
    ('real ComposedRunVerifier denied revoked source same-Run ', marker + 'revoked run='),
    ('missing independently authenticated triple-authority and postflight breaker-denial evidence',
     'missing independently authenticated four-authority and postflight breaker-denial evidence'),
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
     '\t\t\t\t\t"SUBJECT", "ACTOR", "WORKLOAD",\n'),
    ('real ComposedRunVerifier verified three authorities on same-Run ', marker + 'verified run='),
    ('real ComposedRunVerifier denied live postflight breaker drift same-Run ', marker + 'postflight run='),
    ('real ComposedRunVerifier denied revoked source same-Run ', marker + 'revoked run='),
    ('real independent three-source Guard composition failed', 'real independent four-source Guard composition failed'),
    ('actual triple-authority Guard evidence:', 'actual four-authority Guard evidence:'),
])
