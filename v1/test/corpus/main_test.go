//go:build cli && corpus

package corpus

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

const (
	providerGitHub = "github"
	providerGitLab = "gitlab"
)

var reference, candidate cli

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "plumber-corpus-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	oldBin := filepath.Join(dir, "plumber-old")
	build := exec.CommandContext(context.Background(), "go", "build", "-buildvcs=false", "-o", oldBin,
		"github.com/getplumber/plumber")
	build.Stdout, build.Stderr = os.Stderr, os.Stderr
	if err = build.Run(); err != nil {
		fmt.Fprintln(os.Stderr, "build the old plumber:", err)
		os.Exit(1)
	}
	reference = oldCLI(oldBin)
	candidate = oldCLI(oldBin)
	code := m.Run()
	if err = os.RemoveAll(dir); err != nil {
		fmt.Fprintln(os.Stderr, "remove the build dir:", err)
	}
	os.Exit(code)
}
