package github

import (
	"fmt"
	"slices"
	"strings"

	"github.com/getplumber/plumber/internal/ir"
	yamlv3 "gopkg.in/yaml.v3"
)

// knownLockfileVersions are the lockfile formats whose workflows and
// dependencies sections Plumber reads. Another version counts no step as
// locked: its sections may not mean the same.
var knownLockfileVersions = []string{"v0.0.2", "v0.0.3"}

// applyWorkflowLockfile records the branch's workflow lockfile on the
// pipeline: its path (empty when the branch has none), its content, and
// the steps it locks (markLockfileCoverage). Run it once the nested steps
// are resolved. A lockfile Plumber cannot read (readErr, or text it cannot
// parse) keeps its path, locks nothing, and the error says so.
func applyWorkflowLockfile(pipeline *ir.NormalizedPipeline, lockPath, text string, readErr error) error {
	pipeline.WorkflowLockfilePath = lockPath
	if lockPath == "" {
		return nil
	}
	err := readErr
	var lock *ir.WorkflowLockfile
	if err == nil {
		lock, err = parseWorkflowLockfile(text)
	}
	if err != nil {
		return fmt.Errorf("%s: %w; no step counts as locked", lockPath, err)
	}
	pipeline.WorkflowLockfile = lock
	markLockfileCoverage(pipeline)
	return nil
}

// parseWorkflowLockfile reads the workflows and dependencies sections of
// an actions.lock, with every reference keyed by lockfileKey and the
// dependencies sorted.
func parseWorkflowLockfile(text string) (*ir.WorkflowLockfile, error) {
	var raw struct {
		Version      string              `yaml:"version"`
		Workflows    map[string][]string `yaml:"workflows"`
		Dependencies map[string]any      `yaml:"dependencies"`
	}
	if err := yamlv3.Unmarshal([]byte(text), &raw); err != nil {
		return nil, err
	}
	if !slices.Contains(knownLockfileVersions, raw.Version) {
		return nil, fmt.Errorf("unknown lockfile version %q", raw.Version)
	}
	lock := &ir.WorkflowLockfile{Version: raw.Version, Workflows: make(map[string][]string, len(raw.Workflows))}
	for file, refs := range raw.Workflows {
		keys := make([]string, 0, len(refs))
		for _, ref := range refs {
			keys = append(keys, lockfileKey(ref))
		}
		lock.Workflows[file] = keys
	}
	for ref := range raw.Dependencies {
		lock.Dependencies = append(lock.Dependencies, lockfileKey(ref))
	}
	slices.Sort(lock.Dependencies)
	return lock, nil
}

// lockfileKey is a reference the way the lockfile records it: the
// action's repository, lowercased as GitHub resolves it (ir.ActionName),
// without the subpath (gh actions-lock writes `github/codeql-action/init@v4`
// as `github/codeql-action@v4`), then the ref as written, since a ref is
// case-sensitive.
func lockfileKey(ref string) string {
	if _, at, ok := strings.Cut(ref, "@"); ok {
		name := ir.ActionName(ref)
		if parts := strings.SplitN(name, "/", 3); len(parts) == 3 {
			name = parts[0] + "/" + parts[1]
		}
		return name + "@" + at
	}
	return ref
}

// isLocalRef reports the reference forms that are no remote action
// (./, /, $/, docker://): the lockfile never locks them, even when
// gh actions-lock writes a same-repo `$/` action in its dependencies.
func isLocalRef(ref string) bool {
	for _, p := range []string{"./", "/", "$/", "docker://"} {
		if strings.HasPrefix(ref, p) {
			return true
		}
	}
	return false
}

// markLockfileCoverage sets LockedByLockfile on every step the runner
// runs at a locked commit: a remote action in a job whose workflow file
// the lockfile lists, whose reference has a dependency entry and, for a
// step written in the workflow, is listed under that file. A step a
// composite action pulls in is locked only when the step of the workflow
// that calls the composite (Via[0]) is: a composite that runs at its live
// ref, or a local one, runs its own steps live too. A job appended from
// another repository's reusable workflow follows that repository's
// lockfile, which is not read.
func markLockfileCoverage(pipeline *ir.NormalizedPipeline) {
	lock := pipeline.WorkflowLockfile
	if lock == nil {
		return
	}
	for i := range pipeline.Jobs {
		job := &pipeline.Jobs[i]
		if job.Nested {
			continue
		}
		listed, ok := lock.Workflows[ir.WorkflowStateKey(job.OriginFile)]
		if !ok {
			continue
		}
		lockedDirect := map[string]bool{}
		for _, nested := range []bool{false, true} {
			for j := range job.Uses {
				use := &job.Uses[j]
				if use.Nested != nested || isLocalRef(use.Uses) {
					continue
				}
				key := lockfileKey(use.Uses)
				_, hasEntry := slices.BinarySearch(lock.Dependencies, key)
				if !nested {
					use.LockedByLockfile = hasEntry && slices.Contains(listed, key)
					lockedDirect[use.Uses] = use.LockedByLockfile
				} else {
					use.LockedByLockfile = hasEntry && len(use.Via) > 0 && lockedDirect[use.Via[0]]
				}
			}
		}
	}
}
