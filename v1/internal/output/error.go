// Package output holds what the CLI gives back: the exit codes and the error
// that carries one up to main, as golangci-lint's pkg/exitcodes does. The
// JSON report is in output/json.
package output

import "fmt"

// The exit codes of the CLI, as in v0: a run that found issues and a run
// that failed exit differently, so a pipeline can tell them apart. v0's code
// 3 comes in a later step.
const (
	Success     = 0
	IssuesFound = 1 // the analysis worked and found findings
	Failure     = 2 // a command failed: a usage error, or an analysis that didn't run
)

// PlumberError asks main to exit with Code. The command that returns it has
// already printed and logged what it had to, so main prints nothing for it.
type PlumberError struct {
	Code int
}

func (e *PlumberError) Error() string {
	return fmt.Sprintf("exit code %d", e.Code)
}
