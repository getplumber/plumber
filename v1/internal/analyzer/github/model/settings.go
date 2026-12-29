package model

type Environment struct {
	Name            string           `json:"name"`
	ProtectionRules []ProtectionRule `json:"protection_rules"`
}

type ProtectionRule struct {
	Type string `json:"type"`
}

type WorkflowState struct {
	Path  string `json:"path"`
	State string `json:"state"`
}
