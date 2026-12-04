package action

import (
	"encoding/json"
	"errors"
	"regexp"
	"strings"
)

const (
	SandboxOCIStartCapability = "sandbox.oci.start"
	SandboxOCIStartVersion    = "1.0.0"
	SandboxOCIStartAudience   = "trusted-sandbox-executor"
)

var sandboxRef = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$`)

// OCIStartBinding is the exact identity of an already-created, never-started
// OCI object. All values must be resolved from independently trusted Runtime
// and Sandbox sources; caller arguments alone are not an attestation.
// ExecutionSpecDigest binds the observed immutable execution configuration,
// including command, image, user, mounts, network and resource limits.
type OCIStartBinding struct {
	RuntimeAttemptID    string `json:"runtime_attempt_id"`
	SandboxUID          string `json:"sandbox_uid"`
	CommandID           string `json:"command_id"`
	RequestDigest       string `json:"request_digest"`
	EngineID            string `json:"engine_id"`
	ContainerID         string `json:"container_id"`
	ImageID             string `json:"image_id"`
	ExecutionSpecDigest string `json:"execution_spec_digest"`
}

// ResourceRef names an object by daemon and full immutable ID, never a
// mutable container name, image tag, shortened ID or local PID.
func (b OCIStartBinding) ResourceRef() string {
	return "oci-container:" + b.EngineID + "/" + b.ContainerID
}

func validOCIDigest(value string) bool {
	return strings.HasPrefix(value, "sha256:") && validSHA256(strings.TrimPrefix(value, "sha256:"))
}

// OCIStartBinding extracts an exact, typed binding from a resolved action.
// It does not attest that the object exists or has never started, validate
// provider privileges, approve container creation, or grant dispatch.
func (a ActionRequest) OCIStartBinding() (OCIStartBinding, error) {
	if len(a.Arguments) == 0 || len(a.Arguments) > maxArgumentsBytes {
		return OCIStartBinding{}, errors.New("invalid sandbox.oci.start argument size")
	}
	canonical, err := canonicalJSONObject(a.Arguments)
	if err != nil {
		return OCIStartBinding{}, err
	}
	return parseOCIStartBinding(a, canonical)
}

func parseOCIStartBinding(a ActionRequest, canonical []byte) (OCIStartBinding, error) {
	var b OCIStartBinding
	if a.Capability.ID != SandboxOCIStartCapability ||
		a.Capability.Version != SandboxOCIStartVersion || a.Audience != SandboxOCIStartAudience {
		return b, errors.New("invalid sandbox.oci.start capability version or audience")
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(canonical, &fields); err != nil || len(fields) != 8 {
		return b, errors.New("sandbox.oci.start arguments must contain exactly eight binding fields")
	}
	// Exact spelling and presence: encoding/json alone accepts case aliases.
	for _, key := range []string{
		"runtime_attempt_id", "sandbox_uid", "command_id", "request_digest",
		"engine_id", "container_id", "image_id", "execution_spec_digest",
	} {
		if fields[key] == nil {
			return b, errors.New("invalid sandbox.oci.start binding field")
		}
	}
	if err := json.Unmarshal(canonical, &b); err != nil {
		return OCIStartBinding{}, errors.New("sandbox.oci.start binding fields must be strings")
	}
	if !sandboxRef.MatchString(b.RuntimeAttemptID) || !sandboxRef.MatchString(b.SandboxUID) ||
		!sandboxRef.MatchString(b.CommandID) || !sandboxRef.MatchString(b.EngineID) ||
		!validSHA256(b.ContainerID) || !validOCIDigest(b.ImageID) ||
		!validOCIDigest(b.RequestDigest) || !validOCIDigest(b.ExecutionSpecDigest) ||
		a.ResourceRef != b.ResourceRef() {
		return OCIStartBinding{}, errors.New("invalid sandbox.oci.start immutable object binding")
	}
	return b, nil
}
