//go:build cli && corpus

package corpus

import (
	"cmp"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type corpusCase struct {
	name   string
	repo   string
	tag    string
	commit string
}

func runCorpus(t *testing.T, provider string, tt corpusCase) {
	t.Helper()
	path := filepath.Join("testdata", "expected", provider, tt.name+".yaml")
	want, err := readExpected(path)
	if err != nil {
		t.Fatal(err)
	}
	checkPin(t, tt)
	ref := analyze(t, provider, reference, tt)
	cand := analyze(t, provider, candidate, tt)
	if msg := want.check(diffLeaves(ref, cand)); msg != "" {
		t.Errorf("the %s and %s reports of %s don't match %s:\n%s", reference.name, candidate.name, tt.repo, path, msg)
	}
}

func analyze(t *testing.T, provider string, c cli, tt corpusCase) map[string]string {
	t.Helper()
	sb := newSandbox(t, token(t, provider))
	start := time.Now()
	stdout, stderr, code := runRetrying(t, sb, provider, c.bin, c.args(tt))
	t.Logf("%s: %s exited %d in %s", c.name, c.call(tt), code, time.Since(start).Round(time.Second))
	if code != 0 && code != 1 {
		t.Fatalf("%s: %s exited %d\nstdout:\n%s\nstderr:\n%s", c.name, c.call(tt), code, stdout, stderr)
	}
	leaves, err := readReport(filepath.Join(sb.work, reportFile))
	if err != nil {
		t.Fatalf("%s: %v", c.name, err)
	}
	for k, v := range leaves {
		leaves[k] = sb.normalize(v)
	}
	leaves["exit"] = strconv.Itoa(code)
	return leaves
}

type providerToken struct {
	name    string
	read    func() string
	export  string
	access  string
	plumber string
	missing atomic.Bool
}

var tokens = map[string]*providerToken{
	providerGitHub: {
		name:    "GitHub",
		read:    sync.OnceValue(func() string { return cmp.Or(os.Getenv("GITHUB_TOKEN"), os.Getenv("GH_TOKEN")) }),
		export:  "GITHUB_TOKEN (or GH_TOKEN)",
		access:  "read access to public repositories",
		plumber: "GITHUB_TOKEN",
	},
	providerGitLab: {
		name:    "GitLab",
		read:    sync.OnceValue(func() string { return os.Getenv("GITLAB_TOKEN") }),
		export:  "GITLAB_TOKEN",
		access:  "the read_api scope and the Developer role on getplumber/examples/corpus",
		plumber: "GITLAB_TOKEN",
	},
}

func token(t *testing.T, provider string) string {
	t.Helper()
	tok, ok := tokens[provider]
	if !ok {
		t.Fatalf("unknown provider %q", provider)
	}
	if v := tok.read(); v != "" {
		return tok.plumber + "=" + v
	}
	if tok.missing.Swap(true) {
		t.Skipf("no %s token: see the first failure", tok.name)
	}
	t.Fatalf("the %s corpus tests need a token with %s: export %s", tok.name, tok.access, tok.export)
	return ""
}
