// Package output defines the exit codes and the error that carries one. Its subpackages write the reports.
package output

import "fmt"

const (
	Success     = 0
	IssuesFound = 1
	Failure     = 2
	Degraded    = 3
)

type PlumberError struct {
	Code int
}

func (e *PlumberError) Error() string {
	return fmt.Sprintf("exit code %d", e.Code)
}
