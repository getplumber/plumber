package mise

import "github.com/getplumber/plumber/v1/internal/config/setting"

type Tasks struct {
	setting.Toggle

	RequiredTasks RequiredTasks `json:"required_tasks"`
}

type RequiredTasks struct {
	setting.Toggle

	Required []string `json:"required"`
}

func defaultTasks() Tasks {
	return Tasks{Enabled: true, RequiredTasks: RequiredTasks{Required: []string{}}}
}
