//go:build cli && corpus

package corpus

import (
	"cmp"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var requestsSent = regexp.MustCompile(`\d+ API requests sent`)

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
	p := pairs[provider]
	var own map[string]bool
	if provider == providerGitLab {
		own = gitlabCIJobs(t, tt)
	}
	ref, refTime := analyze(t, provider, p.reference, tt, own)
	cand, candTime := analyze(t, provider, p.candidate, tt, own)
	t.Logf("wall time: %s %s, %s %s", p.reference.name, refTime, p.candidate.name, candTime)
	if msg := want.check(diffLeaves(ref, cand), p); msg != "" {
		t.Errorf("the %s and %s reports of %s don't match %s:\n%s", p.reference.name, p.candidate.name, tt.repo, path, msg)
	}
}

func analyze(t *testing.T, provider string, c cli, tt corpusCase, own map[string]bool) (map[string]string, time.Duration) {
	t.Helper()
	sb := newSandbox(t, token(t, provider))
	start := time.Now()
	stdout, stderr, code := runRetrying(t, sb, provider, c.bin, c.args(tt))
	elapsed := time.Since(start).Round(time.Second)
	t.Logf("%s: %s exited %d in %s", c.name, c.call(tt), code, elapsed)
	if sent := requestsSent.FindString(stderr); sent != "" {
		t.Logf("%s: %s", c.name, sent)
	}
	if code != 0 && code != 1 {
		t.Fatalf("%s: %s exited %d\nstdout:\n%s\nstderr:\n%s", c.name, c.call(tt), code, stdout, stderr)
	}
	keys, err := readKeys(sb, c, own)
	if err != nil {
		t.Fatalf("%s: %v", c.name, err)
	}
	keys["exit"] = strconv.Itoa(code)
	return keys, elapsed
}

func readKeys(sb *sandbox, c cli, own map[string]bool) (map[string]string, error) {
	report := filepath.Join(sb.work, reportFile)
	if c.findings == nil {
		leaves, err := readReport(report)
		if err != nil {
			return nil, err
		}
		for k, v := range leaves {
			leaves[k] = sb.normalize(v)
		}
		return leaves, nil
	}
	data, err := os.ReadFile(report)
	if err != nil {
		return nil, fmt.Errorf("read the report: %w", err)
	}
	findings, err := c.findings(data)
	if err != nil {
		return nil, err
	}
	return countFindings(findings, own), nil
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
