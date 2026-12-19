package action

import (
	"strings"
	"testing"
)

func TestCapabilityVersionV1Boundaries(t *testing.T) {
	for _, tc := range []struct {
		name    string
		version string
		want    bool
	}{
		{"normal", "1.0.0", true},
		{"one", "1", true},
		{"128", strings.Repeat("v", 128), true},
		{"129", strings.Repeat("v", 129), false},
		{"512", strings.Repeat("v", 512), false},
		{"empty", "", false},
		{"space", "1. 0", false},
		{"nonascii", "版本1", false},
		{"control", "v\x00", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := validActionCapabilityVersion(tc.version); got != tc.want {
				t.Fatalf("version length=%d got %t want %t", len(tc.version), got, tc.want)
			}
		})
	}
}
