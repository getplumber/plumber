//go:build cli && e2e

package e2e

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

const (
	githubTarget = "getplumber-examples/plumber-cli-e2e"
	gitlabTarget = "getplumber/examples/plumber-cli-e2e"

	githubMiseTarget = "getplumber-examples/plumber-mise-example"
	gitlabMiseTarget = "getplumber/examples/plumber-mise-example"
)

var plumberBin string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "plumber-v1-rewrite-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	plumberBin = filepath.Join(dir, "plumber")
	build := exec.CommandContext(context.Background(), "go", "build", "-buildvcs=false", "-o", plumberBin,
		"github.com/getplumber/plumber/v1/cmd/plumber")
	build.Stdout, build.Stderr = os.Stderr, os.Stderr
	if err = build.Run(); err != nil {
		fmt.Fprintln(os.Stderr, "build plumber:", err)
		os.Exit(1)
	}
	code := m.Run()
	if err = os.RemoveAll(dir); err != nil {
		fmt.Fprintln(os.Stderr, "remove the build dir:", err)
	}
	os.Exit(code)
}
