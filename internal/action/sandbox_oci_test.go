package action

import (
	"encoding/json"
	"strings"
	"testing"
)

func ociStartFixture(t *testing.T) (ActionRequest, OCIStartBinding) {
	t.Helper()
	b := OCIStartBinding{
		RuntimeAttemptID:    "attempt-1",
		SandboxUID:          "sandbox-1",
		CommandID:           "command-1",
		RequestDigest:       "sha256:" + strings.Repeat("1", 64),
		EngineID:            "engine-1",
		ContainerID:         strings.Repeat("2", 64),
		ImageID:             "sha256:" + strings.Repeat("3", 64),
		ExecutionSpecDigest: "sha256:" + strings.Repeat("4", 64),
	}
	a := validActionRequest()
	a.Capability.ID = SandboxOCIStartCapability
	a.Capability.Version = SandboxOCIStartVersion
	a.Audience = SandboxOCIStartAudience
	a.ResourceRef = b.ResourceRef()
	a.Arguments = marshalOCIStart(t, b)
	return a, b
}

func marshalOCIStart(t *testing.T, b OCIStartBinding) []byte {
	t.Helper()
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestOCIStartActionHashBindsEntireOriginalObject(t *testing.T) {
	a, b := ociStartFixture(t)
	if got, err := a.OCIStartBinding(); err != nil || got != b {
		t.Fatalf("binding=%+v err=%v", got, err)
	}
	approved, err := ActionHash(a)
	if err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*OCIStartBinding){
		"attempt":   func(b *OCIStartBinding) { b.RuntimeAttemptID = "attempt-2" },
		"sandbox":   func(b *OCIStartBinding) { b.SandboxUID = "sandbox-2" },
		"command":   func(b *OCIStartBinding) { b.CommandID = "command-2" },
		"request":   func(b *OCIStartBinding) { b.RequestDigest = "sha256:" + strings.Repeat("5", 64) },
		"engine":    func(b *OCIStartBinding) { b.EngineID = "engine-2" },
		"container": func(b *OCIStartBinding) { b.ContainerID = strings.Repeat("6", 64) },
		"image":     func(b *OCIStartBinding) { b.ImageID = "sha256:" + strings.Repeat("7", 64) },
		"spec":      func(b *OCIStartBinding) { b.ExecutionSpecDigest = "sha256:" + strings.Repeat("8", 64) },
	} {
		t.Run(name, func(t *testing.T) {
			changed := b
			mutate(&changed)
			other := a
			other.ResourceRef = changed.ResourceRef()
			other.Arguments = marshalOCIStart(t, changed)
			hash, err := ActionHash(other)
			if err != nil || hash == approved || ApprovalMatchesActionHash(approved, other) {
				t.Fatalf("changed original object binding reused approval: %s, %v", hash, err)
			}
		})
	}
}

func TestOCIStartRejectsAmbiguousAndIncompleteBindings(t *testing.T) {
	a, b := ociStartFixture(t)
	for name, mutate := range map[string]func(*ActionRequest){
		"name":            func(a *ActionRequest) { a.ResourceRef = "container-name" },
		"wrong-daemon":    func(a *ActionRequest) { a.ResourceRef = strings.Replace(a.ResourceRef, "engine-1", "engine-2", 1) },
		"wrong-audience":  func(a *ActionRequest) { a.Audience = "trusted-workspace-executor" },
		"unknown-version": func(a *ActionRequest) { a.Capability.Version = "2.0.0" },
		"missing-field":   func(a *ActionRequest) { a.Arguments = []byte(`{}`) },
		"unknown-field": func(a *ActionRequest) {
			a.Arguments = append(a.Arguments[:len(a.Arguments)-1:len(a.Arguments)-1], []byte(`,"extra":"x"}`)...)
		},
		"case-alias": func(a *ActionRequest) {
			a.Arguments = []byte(strings.Replace(string(a.Arguments), "container_id", "Container_ID", 1))
		},
		"duplicate": func(a *ActionRequest) {
			a.Arguments = append(a.Arguments[:len(a.Arguments)-1:len(a.Arguments)-1], []byte(`,"engine_id":"engine-1"}`)...)
		},
		"short-id": func(a *ActionRequest) {
			v := b
			v.ContainerID = v.ContainerID[:12]
			a.ResourceRef = v.ResourceRef()
			a.Arguments = marshalOCIStart(t, v)
		},
		"image-tag": func(a *ActionRequest) { v := b; v.ImageID = "alpine:latest"; a.Arguments = marshalOCIStart(t, v) },
		"null-uid": func(a *ActionRequest) {
			a.Arguments = []byte(strings.Replace(string(a.Arguments), `"sandbox-1"`, "null", 1))
		},
		"unsafe-engine": func(a *ActionRequest) {
			v := b
			v.EngineID = "engine/1"
			a.ResourceRef = v.ResourceRef()
			a.Arguments = marshalOCIStart(t, v)
		},
	} {
		t.Run(name, func(t *testing.T) {
			changed := a
			changed.Arguments = append([]byte(nil), a.Arguments...)
			mutate(&changed)
			if _, err := ActionHash(changed); err == nil {
				t.Fatal("ambiguous or incomplete OCI binding hashed successfully")
			}
		})
	}
}
