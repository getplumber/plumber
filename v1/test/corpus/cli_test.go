//go:build cli && corpus

package corpus

import (
	"strings"
	"testing"
)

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
		findings: readOldFindings,
	}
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
	keys      func(t *testing.T, tt corpusCase) reportKeys
}

type reportKeys func(sb *sandbox, c cli, data []byte) (map[string]string, error)

func leafKeys(*testing.T, corpusCase) reportKeys {
	return func(sb *sandbox, _ cli, data []byte) (map[string]string, error) {
		leaves, err := parseReport(data)
		if err != nil {
			return nil, err
		}
		for k, v := range leaves {
			leaves[k] = sb.normalize(v)
		}
		return leaves, nil
	}
}

func findingKeys(own func(t *testing.T, tt corpusCase) map[string]bool) func(*testing.T, corpusCase) reportKeys {
	return func(t *testing.T, tt corpusCase) reportKeys {
		t.Helper()
		jobs := own(t, tt)
		return func(_ *sandbox, c cli, data []byte) (map[string]string, error) {
			findings, err := c.findings(data)
			if err != nil {
				return nil, err
			}
			return countFindings(findings, jobs), nil
		}
	}
}
