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

var pairs map[string]pair

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "plumber-corpus-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	oldBin := filepath.Join(dir, "plumber-old")
	v1Bin := filepath.Join(dir, "plumber-v1")
	for _, b := range []struct{ name, out, pkg string }{
		{"the old plumber", oldBin, "github.com/getplumber/plumber"},
		{"plumber v1", v1Bin, "github.com/getplumber/plumber/v1/cmd/plumber"},
	} {
		build := exec.CommandContext(context.Background(), "go", "build", "-buildvcs=false", "-o", b.out, b.pkg)
		build.Stdout, build.Stderr = os.Stderr, os.Stderr
		if err = build.Run(); err != nil {
			fmt.Fprintf(os.Stderr, "build %s: %v\n", b.name, err)
			os.Exit(1)
		}
	}
	pairs = map[string]pair{
		providerGitHub: {reference: oldCLI(oldBin, providerGitHub, githubPlace), candidate: v1CLI(v1Bin), group: groupGitHub},
		providerGitLab: {reference: oldCLI(oldBin, providerGitLab, gitlabPlace), candidate: v1CLI(v1Bin), group: groupGitLab},
	}
	code := m.Run()
	if err = os.RemoveAll(dir); err != nil {
		fmt.Fprintln(os.Stderr, "remove the build dir:", err)
	}
	os.Exit(code)
}
