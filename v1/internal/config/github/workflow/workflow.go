// Package workflow holds the github.workflow settings and their defaults.
package workflow

type Workflow struct {
	Container   Container   `json:"container"`
	Services    Services    `json:"services"`
	Env         Env         `json:"env"`
	Run         Run         `json:"run"`
	Jobs        Jobs        `json:"jobs"`
	Runners     Runners     `json:"runners"`
	Uses        Uses        `json:"uses"`
	Secrets     Secrets     `json:"secrets"`
	Triggers    Triggers    `json:"triggers"`
	Permissions Permissions `json:"permissions"`
	Syntax      Syntax      `json:"syntax"`
}

func Default() Workflow {
	return Workflow{
		Container:   defaultContainer(),
		Services:    defaultServices(),
		Env:         defaultEnv(),
		Run:         defaultRun(),
		Jobs:        defaultJobs(),
		Runners:     defaultRunners(),
		Uses:        defaultUses(),
		Secrets:     defaultSecrets(),
		Triggers:    defaultTriggers(),
		Permissions: defaultPermissions(),
		Syntax:      defaultSyntax(),
	}
}
