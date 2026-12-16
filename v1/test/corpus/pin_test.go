//go:build cli && corpus

package corpus

import (
	"cmp"
	"strings"
	"testing"
)

func checkPin(t *testing.T, tt corpusCase) {
	t.Helper()
	sb := newSandbox(t)
	ref := "refs/tags/" + tt.tag
	peeledRef := ref + "^{}"
	stdout, stderr, code := sb.exec(t.Context(), "git", []string{"ls-remote", tt.repo + ".git", ref, peeledRef})
	if code != 0 {
		t.Fatalf("git ls-remote %s exited %d:\n%s", tt.repo, code, stderr)
	}
	var tagged, peeled string
	for line := range strings.Lines(stdout) {
		sha, name, ok := strings.Cut(strings.TrimSpace(line), "\t")
		if !ok {
			continue
		}
		switch name {
		case ref:
			tagged = sha
		case peeledRef:
			peeled = sha
		}
	}
	commit := cmp.Or(peeled, tagged)
	if commit == "" {
		t.Fatalf("%s has no tag %s", tt.repo, tt.tag)
	}
	if commit != tt.commit {
		t.Fatalf("tag %s of %s moved: it points at %s, the row pins %s", tt.tag, tt.repo, commit, tt.commit)
	}
}
