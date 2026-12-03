package action

import (
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

const metadataCaptureID = "data.metadata.lineage.capture"
const metadataCaptureVersion = "0.1.0"

var metadataResourceRE = regexp.MustCompile(`^datahub-source\.[0-9a-f]{64}$`)
var metadataDigestRE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// validateMetadataCapture checks the capability-specific shape AFTER the
// shared JCS parser rejects duplicate keys and malformed JSON. It does not
// resolve enrollment, authenticate a tenant, authorize, claim or dispatch.
func validateMetadataCapture(version, resource string, canonical []byte) error {
	if version != metadataCaptureVersion || !metadataResourceRE.MatchString(resource) {
		return errors.New("invalid metadata capture capability version or resource")
	}
	var fields map[string]string
	if err := json.Unmarshal(canonical, &fields); err != nil || len(fields) != 4 {
		return errors.New("invalid metadata capture argument shape")
	}
	for _, key := range []string{"snapshot_digest", "candidate_digest", "enrollment_digest"} {
		if !metadataDigestRE.MatchString(fields[key]) {
			return errors.New("invalid metadata capture digest")
		}
	}
	urn := fields["dataset_urn"]
	if len(urn) > 2048 || !utf8.ValidString(urn) ||
		!strings.HasPrefix(urn, "urn:li:dataset:(") || !strings.HasSuffix(urn, ")") ||
		strings.IndexFunc(urn, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 {
		return errors.New("invalid metadata capture dataset URN")
	}
	return nil
}
