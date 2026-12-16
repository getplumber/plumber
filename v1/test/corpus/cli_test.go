//go:build cli && corpus

package corpus

import "strings"

const reportFile = "report.json"

type cli struct {
	name string
	bin  string
	args func(tt corpusCase) []string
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

func (c cli) call(tt corpusCase) string {
	return "plumber " + strings.Join(c.args(tt), " ")
}
