//go:build cli && corpus

package corpus

import (
	"strings"
	"testing"
)

const reportFile = "report.json"

type cli struct {
	name        string
	bin         string
	listsUnread bool
	args        func(tt corpusCase) []string
	findings    func(tt corpusCase, data []byte) ([]finding, error)
}

func oldCLI(bin, provider string, place placeFunc) cli {
	codes := newCodes(provider)
	return cli{
		name: "old",
		bin:  bin,
		args: func(tt corpusCase) []string {
			return []string{"analyze", tt.repo, "--branch", tt.tag, "-o", reportFile}
		},
		findings: func(tt corpusCase, data []byte) ([]finding, error) {
			return readOldFindings(tt, data, codes, place)
		},
	}
}

func v1CLI(bin string) cli {
	return cli{
		name:        "v1",
		listsUnread: true,
		bin:         bin,
		args: func(tt corpusCase) []string {
			return []string{"analyze", tt.repo, "--ref", tt.tag, "-o", reportFile, "--log-level", "debug"}
		},
		findings: func(_ corpusCase, data []byte) ([]finding, error) {
			return readV1Findings(data)
		},
	}
}

func (c cli) with(flags ...string) cli {
	args := c.args
	c.args = func(tt corpusCase) []string { return append(args(tt), flags...) }
	return c
}

func (c cli) call(tt corpusCase) string {
	return "plumber " + strings.Join(c.args(tt), " ")
}

type pair struct {
	reference cli
	candidate cli
	group     func(t *testing.T, tt corpusCase) groupFunc
}

type groupFunc func([]finding) []finding

func groupGitLab(t *testing.T, tt corpusCase) groupFunc {
	t.Helper()
	own := gitlabCIJobs(t, tt)
	return func(findings []finding) []finding { return groupIncludes(findings, own) }
}

func groupGitHub(*testing.T, corpusCase) groupFunc {
	return groupImports
}
