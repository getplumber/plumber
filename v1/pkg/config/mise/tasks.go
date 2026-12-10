package mise

import "github.com/getplumber/plumber/v1/pkg/config/control"

type Tasks struct {
	control.Toggle

	Required []string `json:"required,omitzero"`
}

func defaultTasks() Tasks {
	return Tasks{}
}
