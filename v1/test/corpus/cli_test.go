//go:build cli && corpus

package corpus

import "strings"

const reportFile = "report.json"

type cli struct {
	name     string
	bin      string
	args     func(tt corpusCase) []string
	findings func(data []byte) ([]finding, error)
}

func oldCLI(bin string) cli {
	return cli{
		name: "old",
		bin:  bin,
		args: func(tt corpusCase) []string {
			return []string{"analyze", tt.repo, "--branch", tt.tag, "-o", reportFile}
		},
	}
}

func (c cli) withFindings(read func(data []byte) ([]finding, error)) cli {
	c.findings = read
	return c
}

func v1CLI(bin string) cli {
	return cli{
		name: "v1",
		bin:  bin,
		args: func(tt corpusCase) []string {
			return []string{"analyze", tt.repo, "--ref", tt.tag, "-o", reportFile, "--log-level", "debug"}
		},
		findings: readV1Findings,
	}
}

func (c cli) call(tt corpusCase) string {
	return "plumber " + strings.Join(c.args(tt), " ")
}

type pair struct {
	reference cli
	candidate cli
}
