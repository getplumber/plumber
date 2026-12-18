package ir

import (
	"strings"

	"github.com/getplumber/plumber/internal/expr"
	"github.com/getplumber/plumber/internal/runners"
)

// githubWorkflowsPathMarker is the repo-relative directory every GitHub
// Actions workflow file lives under, the anchor WorkflowStateKey looks
// for to strip off a local scan's absolute filesystem prefix.
const githubWorkflowsPathMarker = ".github/workflows/"

// WorkflowStateKey normalizes originFile to the repo-relative form
// WorkflowStates is keyed by: the remote scan already sets Job.OriginFile
// to that form, so it passes through unchanged, but the local scan sets
// it to the absolute filesystem path (the workflows directory joined
// with the file name), which never matches the map directly. Slashes are
// normalized to "/" first, since filepath.Join on the local scan uses
// the OS separator. originFile is returned unchanged when the marker is
// not found at all (an unexpected shape, safer than guessing).
func WorkflowStateKey(originFile string) string {
	normalized := strings.ReplaceAll(originFile, "\\", "/")
	idx := strings.Index(normalized, githubWorkflowsPathMarker)
	if idx < 0 {
		return originFile
	}
	return normalized[idx:]
}

// MarkInert fills Job.Inert on every job of p that cannot run at all:
// its workflow is disabled or misses a reference in the workflow
// lockfile, its runner label is retired, it has no trigger, it is a
// reusable workflow nobody calls, its lockfile entry is ambiguous, or it
// is pinned to another repository. An inert job
// starts no attack path and is walked
// by none (see every_dead in policies/situation/situation.rego, which
// also reads this field, and liveSituation in control/paths.go, which
// reads it the same way it already reads Job.Dead).
//
// A no-op on GitLab: every reason below reads a GitHub-only signal
// (workflow state, runs-on, workflow_call, the triggers a workflow
// declares). Gating the whole function on the pipeline's provider,
// rather than on WorkflowHasTriggers alone, keeps a GitLab job's always-
// empty Triggers from misreading as "no trigger": a GitLab job simply
// never carries this field at all, by design (see Job.Triggers).
func MarkInert(p *NormalizedPipeline) {
	if p == nil || p.Provider != ProviderGitHub {
		return
	}
	byName := make(map[string]Job, len(p.Jobs))
	for _, j := range p.Jobs {
		byName[j.Name] = j
	}
	f := inertFacts{byName: byName, unlisted: lockfileUnlistedByFile(p)}
	for i := range p.Jobs {
		p.Jobs[i].Inert = inertReason(p, f, p.Jobs[i])
	}
}

// inertReason decides job's reason, in the one precedence order a job
// can carry at most one of: actions disabled (repository-wide), the
// job's own workflow disabled, a reference its workflow's lockfile entry
// misses, no trigger, a workflow_call job nobody
// calls, a retired runner label, an ambiguous lockfile entry, then a
// condition that only ever runs in another repository.
//
// The repository-wide flag only covers a job whose workflow the listing
// actually reported: the listing names the default branch's registered
// workflows only, so a workflow present in the analysed checkout but
// absent from it (one added on a feature branch) still runs, and keeps
// whatever reason the rest of this order gives it.
func inertReason(p *NormalizedPipeline, f inertFacts, job Job) string {
	if reason := workflowStateReason(p, f, job, 0); reason != "" {
		return reason
	}
	if !job.WorkflowHasTriggers && len(job.Triggers) == 0 {
		return "no trigger"
	}
	if len(job.Triggers) == 1 && job.Triggers[0] == "workflow_call" && len(job.Callers) == 0 {
		return "workflow_call without a caller"
	}
	if reason := retiredRunnerReason(job); reason != "" {
		return reason
	}
	if reason := ambiguousLockfileReason(job); reason != "" {
		return reason
	}
	return repositoryLiteralReason(p, job)
}

// ambiguousLockfileReason names the first step of job whose own `uses:`
// the workflow lockfile locks while its ref names both a tag and a
// branch upstream on different commits: the runner refuses that entry
// at job setup (#700). A reference a composite action pulls in is not
// proven to stop the job.
func ambiguousLockfileReason(job Job) string {
	for _, use := range job.Uses {
		if use.LockedByLockfile && len(use.Via) == 0 && use.Metadata != nil && use.Metadata.RefBranchDiffers {
			return "lockfile entry ambiguous (" + use.Uses + ")"
		}
	}
	return ""
}

// workflowStateReason is the repository-wide and the workflow-level
// reason, in that order. A job appended from another repository's
// workflow (Nested) has a workflow no listing names: it runs only for its
// calls, so it reads its calling jobs' workflows instead, and is inert
// only when every call is (the first call's reason names it). A call the
// scan does not have, or a chain deeper than maxInertCallDepth, decides
// nothing.
func workflowStateReason(p *NormalizedPipeline, f inertFacts, job Job, depth int) string {
	if job.Nested && len(job.Callers) > 0 {
		if depth >= maxInertCallDepth {
			return ""
		}
		reason := ""
		for _, c := range job.Callers {
			caller, ok := f.byName[c.Job]
			if !ok {
				return ""
			}
			r := workflowStateReason(p, f, caller, depth+1)
			if r == "" {
				return ""
			}
			if reason == "" {
				reason = r
			}
		}
		return reason
	}
	if p.ActionsDisabled && workflowListed(p, job) {
		return "actions disabled"
	}
	if reason := workflowDisabledReason(p, job); reason != "" {
		return reason
	}
	return f.unlisted[job.OriginFile]
}

// inertFacts are what MarkInert computes once for every job: the jobs by
// name, and lockfileUnlistedByFile.
type inertFacts struct {
	byName   map[string]Job
	unlisted map[string]string
}

// lockfileUnlistedByFile maps each workflow file to its reason when a step
// written in it uses a reference the workflow's lockfile entry does not
// list, naming the first one: the runner refuses the whole run at startup
// (#707).
func lockfileUnlistedByFile(p *NormalizedPipeline) map[string]string {
	out := map[string]string{}
	for _, job := range p.Jobs {
		if job.Nested || out[job.OriginFile] != "" {
			continue
		}
		for _, use := range job.Uses {
			if use.LockfileUnlisted && len(use.Via) == 0 {
				out[job.OriginFile] = "lockfile missing " + use.Uses
				break
			}
		}
	}
	return out
}

// maxInertCallDepth bounds the walk up a chain of nested calls, a guard
// against a malformed cycle (the nested resolution never builds one).
const maxInertCallDepth = 16

// workflowDisabledReason reads the job's own workflow state off
// p.WorkflowStates, keyed by WorkflowStateKey(job.OriginFile): the
// workflows-listing fetch always keys its map by the repo-relative path
// (".github/workflows/<file>"), the same shape the remote scan's
// OriginFile already carries, but the local scan's OriginFile is the
// absolute filesystem path (dir joined with the file name), so the two
// need normalizing onto one another before they can be compared. Empty
// when the states lane never resolved (WorkflowStatesKnown false), when
// the job's workflow is not in the map (a lookup gap, never treated as
// disabled) or when its state is the healthy "active".
func workflowDisabledReason(p *NormalizedPipeline, job Job) string {
	if !p.WorkflowStatesKnown {
		return ""
	}
	state, ok := p.WorkflowStates[WorkflowStateKey(job.OriginFile)]
	if !ok || state == "" || state == "active" {
		return ""
	}
	return "workflow disabled (" + state + ")"
}

// workflowListed is whether the job's own workflow appears in
// p.WorkflowStates, matched by the same normalized key
// workflowDisabledReason reads.
func workflowListed(p *NormalizedPipeline, job Job) bool {
	if !p.WorkflowStatesKnown {
		return false
	}
	_, ok := p.WorkflowStates[WorkflowStateKey(job.OriginFile)]
	return ok
}

// retiredRunnerReason reads job.RunsOn against runners.Retired: a single
// label is enough on its own, a list of several is inert only when every
// one of them is retired (the conservative reading), named by
// the first retired label in the list. RunsOnExpression or an empty
// RunsOn (no literal label the collector could read) sets nothing.
func retiredRunnerReason(job Job) string {
	if job.RunsOnExpression || len(job.RunsOn) == 0 {
		return ""
	}
	first := ""
	for _, label := range job.RunsOn {
		if !runners.Retired(label) {
			return ""
		}
		if first == "" {
			first = label
		}
	}
	return "runner label retired (" + first + ")"
}

// repositoryFacts resolves only github.repository, to the repository
// actually being scanned; every other reference stays unresolved, so
// Eval only ever decides the part of a condition that compares
// github.repository against a literal.
type repositoryFacts struct {
	repository string
}

func (f repositoryFacts) Resolve(ref string) (string, bool) {
	if ref == "github.repository" {
		return f.repository, true
	}
	return "", false
}

// githubRepositoryRef is the single reference repositoryLiteralReason
// resolves, read by expr.Eval and reused to find the literal the
// condition compares it against (expr.ComparedLiteral).
var githubRepositoryRef = []string{"github.repository"}

// repositoryLiteralReason reports a job whose own `if:` is provably
// False for the repository actually being scanned and compares
// github.repository to a literal. A positive comparison (`if:
// github.repository == 'other/repo'`) names the one place the job runs:
// "runs only in other/repo". A negated one (`if: github.repository !=
// 'me/repo'`, the "everywhere except the template repository" shape)
// names the one place it never runs: "runs everywhere except me/repo".
// A positive comparison wins when the condition carries both.
func repositoryLiteralReason(p *NormalizedPipeline, job Job) string {
	if job.If == "" || p.ProjectPath == "" {
		return ""
	}
	if expr.Eval(job.If, repositoryFacts{repository: p.ProjectPath}) != expr.False {
		return ""
	}
	comparisons := expr.Comparisons(job.If, githubRepositoryRef)
	for _, c := range comparisons {
		if !c.Negated {
			return "runs only in " + c.Literal
		}
	}
	if len(comparisons) > 0 {
		return "runs everywhere except " + comparisons[0].Literal
	}
	return ""
}
