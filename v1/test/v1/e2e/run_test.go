//go:build cli && e2e

package e2e

import (
	"cmp"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

type e2eCase struct {
	name   string
	args   []string
	inputs []string
	public bool
}

func runRows(t *testing.T, provider string, tests []e2eCase) {
	t.Helper()
	files, err := filepath.Glob(filepath.Join("testdata", provider, "golden", t.Name(), "*.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		row := strings.TrimSuffix(filepath.Base(file), ".yaml")
		if !slices.ContainsFunc(tests, func(tt e2eCase) bool { return tt.name == row }) {
			t.Errorf("%s has no row: delete it, or add the row %q", file, row)
		}
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runE2E(t, provider, tt)
		})
	}
}

func runE2E(t *testing.T, provider string, tt e2eCase) {
	t.Helper()
	path := filepath.Join("testdata", provider, "golden", t.Name()+".yaml")
	if *update {
		if err := run(t, provider, tt).write(path); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := readGolden(path)
	if err != nil {
		t.Fatal(err)
	}
	got := run(t, provider, tt)
	if diff := want.cmp(got); diff != "" {
		t.Errorf("%s: output differs from %s:\n%s", got.Command, path, diff)
	}
}

func run(t *testing.T, provider string, tt e2eCase) *golden {
	t.Helper()
	sb := newSandbox(t, provider, tt)
	if !tt.public {
		sb.envs = append(sb.envs, token(t, provider))
	}

	stdout, stderr, code := runRetrying(t, sb, provider, tt.args)

	if tt.public && strings.Contains(stdout+stderr, "rate limit") {
		t.Skip("the hourly limit of requests without a token is reached: nothing was compared")
	}

	got, err := sb.newGolden(tt, code)
	if err != nil {
		t.Fatalf("%v\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
	}
	return got
}

func plumberCall(args []string) string {
	return "plumber " + strings.Join(args, " ")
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
		access:  "read access to getplumber-examples/plumber-cli-e2e and plumber-mise-example",
		plumber: "GITHUB_TOKEN",
	},
	providerGitLab: {
		name:    "GitLab",
		read:    sync.OnceValue(func() string { return os.Getenv("GITLAB_TOKEN") }),
		export:  "GITLAB_TOKEN",
		access:  "read access to getplumber/examples/plumber-cli-e2e and plumber-mise-example",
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
	t.Fatalf("the %s e2e tests need a token with %s: export %s", tok.name, tok.access, tok.export)
	return ""
}
