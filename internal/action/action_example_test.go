package action_test

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/avaargsh/EngageGuard/internal/action"
)

// Hash reads the fixed-shape WorkspaceWrite v0.1 fixture and returns its digest.
// That digest is a compatibility vector, not a general ActionRequest hash.
func ExampleHash() {
	data, err := os.ReadFile("../../testdata/workspace-actionhash-v01.json")
	if err != nil {
		fmt.Println(err)
		return
	}
	var fixture struct {
		Vectors []struct {
			Name   string                `json:"name"`
			Action action.WorkspaceWrite `json:"action"`
			SHA256 string                `json:"sha256"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(data, &fixture); err != nil {
		fmt.Println(err)
		return
	}
	var name string
	var write action.WorkspaceWrite
	var want string
	for _, vector := range fixture.Vectors {
		if vector.Name == "base" {
			name = vector.Name
			write = vector.Action
			want = vector.SHA256
		}
	}
	digest, err := action.Hash(write)
	if err != nil || digest != want {
		fmt.Println("fixture mismatch")
		return
	}
	fmt.Println(name)
	fmt.Println(digest)
	// Output:
	// base
	// 5dbeace589dcd3578e124aa8a90959e394822872bd973f41a36f88226681fa8f
}
