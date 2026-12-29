//go:build cli && corpus

package corpus

import (
	"cmp"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var requestsSent = regexp.MustCompile(`\d+ API requests sent`)

type corpusCase struct {
	name     string
	repo     string
	tag      string
	commit   string
	slow     bool
	degraded bool
}

const slowEnv = "PLUMBER_CORPUS_SLOW"

func runCorpus(t *testing.T, provider string, tt corpusCase) {
	t.Helper()
	if tt.slow && os.Getenv(slowEnv) == "" {
		t.Skipf("%s is slow: set %s=1 to run it", tt.repo, slowEnv)
	}
	path := filepath.Join("testdata", "expected", provider, tt.name+".yaml")
	want, err := readExpected(path)
	if err != nil {
		t.Fatal(err)
	}
	checkPin(t, tt)
	p := pairs[provider]
	group := p.group(t, tt)
	ref, refTime := analyze(t, provider, p.reference, tt, group)
	cand, candTime := analyze(t, provider, p.candidate, tt, group)
	t.Logf("wall time: %s %s, %s %s", p.reference.name, refTime, p.candidate.name, candTime)
	if msg := want.check(diffKeys(ref, cand), p); msg != "" {
		t.Errorf("the %s and %s reports of %s don't match %s:\n%s", p.reference.name, p.candidate.name, tt.repo, path, msg)
	}
}

func analyze(t *testing.T, provider string, c cli, tt corpusCase, group groupFunc) (map[string]int, time.Duration) {
	t.Helper()
	sb := newSandbox(t, token(t, provider))
	start := time.Now()
	stdout, stderr, code := runRetrying(t, sb, provider, c.bin, c.args(tt))
	elapsed := time.Since(start).Round(time.Second)
	t.Logf("%s: %s exited %d in %s", c.name, c.call(tt), code, elapsed)
	if sent := requestsSent.FindString(stderr); sent != "" {
		t.Logf("%s: %s", c.name, sent)
	}
	if code != 0 && code != 1 && (code != 3 || !tt.degraded || !c.listsUnread) {
		t.Fatalf("%s: %s exited %d\nstdout:\n%s\nstderr:\n%s", c.name, c.call(tt), code, stdout, stderr)
	}
	data, err := os.ReadFile(filepath.Join(sb.work, reportFile))
	if err != nil {
		t.Fatalf("%s: read the report: %v", c.name, err)
	}
	findings, err := c.findings(tt, data)
	if err != nil {
		t.Fatalf("%s: %v", c.name, err)
	}
	keys := countFindings(group(findings))
	keys["exit"] = code
	return keys, elapsed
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
		access:  "the read_api scope and the Maintainer role on getplumber/examples/corpus",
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
