package control

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	githubpkg "github.com/getplumber/plumber/github"
)

// TestJobOutputCheckoutAnchorsTheDirectCheckoutPath pins #747: a fork
// commit checked out through a job output gives the attack path the same
// checkout gives when it names the event field itself.
func TestJobOutputCheckoutAnchorsTheDirectCheckoutPath(t *testing.T) {
	const viaOutput = `on:
  workflow_run:
    workflows: [Trigger]
    types: [completed]
permissions:
  contents: read
jobs:
  context:
    runs-on: ubuntu-latest
    outputs:
      sha: ${{ steps.ctx.outputs.SHA }}
    steps:
      - id: ctx
        env:
          SHA: ${{ github.event.workflow_run.head_sha }}
        run: echo "SHA=$SHA" >> "$GITHUB_OUTPUT"
  test:
    needs: context
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ needs.context.outputs.sha }}
      - run: npm ci && npm test
        env:
          API_KEY: ${{ secrets.API_KEY }}
`
	direct := strings.Replace(viaOutput, "needs.context.outputs.sha", "github.event.workflow_run.head_sha", 1)

	got, want := prTargetPath(t, viaOutput), prTargetPath(t, direct)
	if got.Sentence != want.Sentence || got.Tier != want.Tier || got.State != want.State || got.Entry.PinnedSha != want.Entry.PinnedSha {
		t.Errorf("through the output: %v %v pinned=%v %q\ndirect: %v %v pinned=%v %q",
			got.Tier, got.State, got.Entry.PinnedSha, got.Sentence, want.Tier, want.State, want.Entry.PinnedSha, want.Sentence)
	}
	if got.Tier != TierCritical {
		t.Errorf("tier = %v, want %v", got.Tier, TierCritical)
	}
}

// prTargetPath is the path entering job test of workflow by its checkout.
func prTargetPath(t *testing.T, workflow string) AttackPath {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, ".github", "workflows")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "e2e.yml"), []byte(workflow), 0o644); err != nil {
		t.Fatal(err)
	}
	p, _, err := githubpkg.ScanGitHubWorkflowsWithProgress("acme/app", "main", root, "", false, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, job := range p.Jobs {
		if job.Name != "e2e/test" {
			continue
		}
		job.OriginFile = ".github/workflows/e2e.yml"
		_, paths := endToEnd(t, job)
		for _, path := range paths {
			if path.EntryKind == EntryPRTarget {
				return path
			}
		}
	}
	t.Fatal("no pr_target path from e2e/test")
	return AttackPath{}
}
