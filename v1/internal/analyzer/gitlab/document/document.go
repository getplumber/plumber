// Package document holds what the checks of the gitlab analyzer read.
package document

import (
	"strings"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
)

const (
	HostVariable          = "CI_SERVER_FQDN"
	ProjectVariable       = "CI_PROJECT_PATH"
	DefaultBranchVariable = "CI_DEFAULT_BRANCH"
	registryVariable      = "CI_REGISTRY"
)

type Document struct {
	CI          *model.Config            `json:"ci"`
	Project     *model.Project           `json:"project,omitempty"`
	Scripts     map[string][]string      `json:"-"`
	Environment map[string]string        `json:"-"`
	Variables   []model.SettingsVariable `json:"-"`
	BranchRules []model.BranchRule       `json:"-"`
	Branches    []string                 `json:"-"`
	TagRules    []model.TagRule          `json:"-"`
	Tags        []string                 `json:"-"`

	ApprovalRules    []model.ApprovalRule    `json:"-"`
	ApprovalSettings *model.ApprovalSettings `json:"-"`
	MergeSettings    *model.MergeSettings    `json:"-"`
	CacheSettings    *model.CacheSettings    `json:"-"`
	Members          model.MemberCounts      `json:"-"`
	PolicyProject    model.PolicyProject     `json:"-"`
}

func (d *Document) Problems() []string {
	var out []string
	for _, p := range d.CI.Plumber.Problems {
		out = append(out, p.String())
	}
	return out
}

func OfflineProject(env map[string]string) *model.Project {
	p := model.Project{
		Path:          env[ProjectVariable],
		Host:          strings.ToLower(env[HostVariable]),
		RegistryHost:  strings.ToLower(env[registryVariable]),
		DefaultBranch: env[DefaultBranchVariable],
	}
	if p == (model.Project{}) {
		return nil
	}
	if p.RegistryHost == "" && p.Host != "" {
		p.RegistryHost = "registry." + p.Host
	}
	return &p
}
