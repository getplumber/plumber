package model

import "strings"

type Project struct {
	Path          string `json:"path"`
	Host          string `json:"host"`
	RegistryHost  string `json:"registry_host"`
	DefaultBranch string `json:"default_branch"`
}

func (p *Project) Group() string {
	if p == nil {
		return ""
	}
	group, _, _ := strings.Cut(strings.ToLower(p.Path), "/")
	return group
}
