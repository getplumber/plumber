// Package exitcode defines the exit codes and the error that carries one.
package exitcode

import "fmt"

const (
	Passed       = 0
	BelowMinimum = 1
	Fatal        = 2
	Degraded     = 3
)

type Error struct {
	Code int
}

func (e *Error) Error() string {
	return fmt.Sprintf("exit code %d", e.Code)
}
