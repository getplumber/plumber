package control

import (
	"context"
	"os"
	"testing"

	"github.com/getplumber/plumber/configuration"
	"github.com/getplumber/plumber/internal/repofs"
)

// TestMain disables the collector's GitHub API metadata enrichment
// globally for the control package's tests. See the matching file
// under policies/ for the rationale. A remote run reads the mise files
// of an empty repository unless a test swaps in its own (the default
// configuration turns mise on, and the test servers serve no tree).
func TestMain(m *testing.M) {
	if err := os.Setenv("PLUMBER_DISABLE_GITHUB_API", "1"); err != nil {
		panic(err)
	}
	newGitHubRemoteFiles = func(string, string, string, string) (repofs.Source, error) { return emptyRepo{}, nil }
	newGitLabRemoteFiles = func(*configuration.Configuration, string) (repofs.Source, error) { return emptyRepo{}, nil }
	os.Exit(m.Run())
}

// emptyRepo is a remote repository with no file.
type emptyRepo struct{}

func (emptyRepo) List(context.Context) ([]repofs.Entry, error) {
	return nil, nil
}

func (emptyRepo) Read(context.Context, []string) (map[string]repofs.Blob, error) {
	return map[string]repofs.Blob{}, nil
}
