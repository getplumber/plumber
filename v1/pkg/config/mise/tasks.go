package mise

import "github.com/getplumber/plumber/v1/pkg/config/control"

// Tasks is the configuration of the check mise.tasks: every mise project
// declares the required tasks.
type Tasks struct {
	control.Toggle

	// Tasks every mise project must declare, by name or alias, globs allowed
	// (such as lint:*).
	Required []string `json:"required,omitzero"`
}

// defaultTasks returns the tasks check of the built-in default: off, since
// the required tasks depend on the repository.
func defaultTasks() Tasks {
	return Tasks{}
}
