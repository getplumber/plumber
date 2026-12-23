package model

import (
	"fmt"
	"slices"

	"gopkg.in/yaml.v3"
)

const (
	LockfilePath     = WorkflowsDir + "/actions.lock"
	maxLockfileBytes = 16 << 20
)

var lockfileVersions = []string{"v0.0.2", "v0.0.3"}

type Lockfile struct {
	Workflows    map[string]map[string]bool `json:"workflows"`
	Dependencies map[string]bool            `json:"dependencies"`
}

func ParseLockfile(data []byte) (*Lockfile, error) {
	if len(data) > maxLockfileBytes {
		return nil, fmt.Errorf("it is over %d MiB", maxLockfileBytes>>20)
	}
	var written struct {
		Version      string              `yaml:"version"`
		Workflows    map[string][]string `yaml:"workflows"`
		Dependencies map[string]any      `yaml:"dependencies"`
	}
	if err := yaml.Unmarshal(data, &written); err != nil {
		return nil, err
	}
	if !slices.Contains(lockfileVersions, written.Version) {
		return nil, fmt.Errorf("unknown lockfile version %q", written.Version)
	}
	lock := &Lockfile{Workflows: map[string]map[string]bool{}, Dependencies: map[string]bool{}}
	for file, uses := range written.Workflows {
		lock.Workflows[file] = map[string]bool{}
		for _, u := range uses {
			lock.Workflows[file][LockfileKey(u)] = true
		}
	}
	for uses := range written.Dependencies {
		lock.Dependencies[LockfileKey(uses)] = true
	}
	return lock, nil
}

func LockfileKey(uses string) string {
	owner, repo, _, ref := SplitUses(uses)
	return Reference{Owner: owner, Repo: repo, Ref: ref}.Revision()
}
