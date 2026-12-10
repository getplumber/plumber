package ir

import (
	"fmt"
	"path"
	"slices"
	"strings"
	"time"
)

// pullRequestTargetDefaultBlock is when GitHub starts blocking
// pull_request_target by default on public repositories, at UTC midnight.
// See https://github.blog/changelog/2026-11-02-pull_request_target-blocked-by-default-december-2
func pullRequestTargetDefaultBlock() time.Time {
	return time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)
}

const (
	eventPullRequestTarget = "pull_request_target"

	// eventAllowed, eventBlocked and eventUnknown are the values of
	// eventDecision.Status.
	eventAllowed = "allowed"
	eventBlocked = "blocked"
	eventUnknown = "unknown"

	eventDefaultRuleEvidence = "GitHub default rule"
)

// eventDecision says whether an Actions policy lets an event run for one
// workflow file.
type eventDecision struct {
	// Status is "allowed", "blocked" or "unknown".
	Status string
	// Evidence names the deciding policy or the GitHub default rule. Empty
	// when Status is "unknown".
	Evidence string
}

// resolveEvent decides whether event runs for workflowPath (repository
// relative, such as ".github/workflows/ci.yml"). Rules, in order:
//  1. An active policy with an event rule applies to the file: the event
//     is allowed when every such policy lists it, blocked otherwise.
//  2. Policies are readable, none has an event rule (whatever its
//     enforcement or the files it targets), the repository is public on
//     github.com and now is past pullRequestTargetDefaultBlock:
//     pull_request_target is blocked by GitHub's default rule. Any policy
//     with an event rule lifts the default rule for the whole repository,
//     even a disabled one or one that excludes every workflow; a policy
//     without one doesn't (observed on github.com, 2026-12-03).
//  3. Anything else is unknown.
func resolveEvent(policies []ActionsPolicy, known, public, githubDotCom bool, now time.Time, workflowPath, event string) eventDecision {
	unknown := eventDecision{Status: eventUnknown}
	if !known {
		return unknown
	}
	eventPolicies := 0
	var deciding []ActionsPolicy
	for _, p := range policies {
		if !p.HasEventRule {
			continue
		}
		eventPolicies++
		if p.Enforcement == "active" && policyApplies(p, workflowPath) {
			deciding = append(deciding, p)
		}
	}
	if len(deciding) > 0 {
		for _, p := range deciding {
			if !slices.Contains(p.AllowedEvents, event) {
				return eventDecision{Status: eventBlocked, Evidence: policyEvidence(p)}
			}
		}
		return eventDecision{Status: eventAllowed, Evidence: policyEvidence(deciding[0])}
	}
	if eventPolicies == 0 && event == eventPullRequestTarget && public && githubDotCom && !now.Before(pullRequestTargetDefaultBlock()) {
		return eventDecision{Status: eventBlocked, Evidence: eventDefaultRuleEvidence}
	}
	return unknown
}

func policyEvidence(p ActionsPolicy) string {
	return fmt.Sprintf("policy %q (%s)", p.Name, strings.ToLower(p.SourceType))
}

// policyApplies reports whether the policy's workflow_path conditions
// cover workflowPath. An empty include list or "~ALL" matches every
// workflow; an exclude match wins. Patterns match per path segment, `*`
// never crosses a "/", and `**` spans any number of segments. Matching is
// case-sensitive.
func policyApplies(p ActionsPolicy, workflowPath string) bool {
	segs := strings.Split(workflowPath, "/")
	for _, ex := range p.ExcludePaths {
		if globMatch(strings.Split(ex, "/"), segs) {
			return false
		}
	}
	if len(p.IncludePaths) == 0 {
		return true
	}
	for _, in := range p.IncludePaths {
		if in == "~ALL" || globMatch(strings.Split(in, "/"), segs) {
			return true
		}
	}
	return false
}

func globMatch(pat, segs []string) bool {
	if len(pat) == 0 {
		return len(segs) == 0
	}
	if pat[0] == "**" {
		for i := 0; i <= len(segs); i++ {
			if globMatch(pat[1:], segs[i:]) {
				return true
			}
		}
		return false
	}
	if len(segs) == 0 {
		return false
	}
	ok, err := path.Match(pat[0], segs[0])
	if err != nil || !ok {
		return false
	}
	return globMatch(pat[1:], segs[1:])
}

// ApplyEventPolicies fills BlockedTriggers, UnverifiedTriggers and
// EventPolicyEvidence on the jobs of a GitHub pipeline, and BlockedTriggers
// and EventPolicyEvidence on their reusable callers. Only
// pull_request_target is resolved. A job is unverified only when the
// policies lane ran and the listing could not be read on a public
// repository: a decision left unknown for another reason carries no note.
func ApplyEventPolicies(p *NormalizedPipeline, githubDotCom bool, now time.Time) {
	if p == nil {
		return
	}
	public := p.Visibility == VisibilityPublic
	for i := range p.Jobs {
		j := &p.Jobs[i]
		if j.Nested || !slices.Contains(j.Triggers, eventPullRequestTarget) {
			continue
		}
		d := resolveEvent(p.ActionsPolicies, p.ActionsPoliciesKnown, public, githubDotCom, now, WorkflowStateKey(j.OriginFile), eventPullRequestTarget)
		switch {
		case d.Status == eventBlocked:
			j.BlockedTriggers = []string{eventPullRequestTarget}
			j.EventPolicyEvidence = d.Evidence
		case d.Status == eventUnknown && public && githubDotCom && p.ActionsPoliciesChecked && !p.ActionsPoliciesKnown:
			j.UnverifiedTriggers = []string{eventPullRequestTarget}
		}
	}
	idx := make(map[string]int, len(p.Jobs))
	for i, j := range p.Jobs {
		if _, dup := idx[j.Name]; !dup {
			idx[j.Name] = i
		}
	}
	type blocked struct {
		triggers []string
		evidence string
	}
	memo := map[string]blocked{}
	visiting := map[string]bool{}
	// blockedOf is what is blocked for the workflow a job runs from, with
	// the evidence of the first blocked top-of-chain job found. A reusable
	// job (workflow_call) runs from its callers' files: only what is
	// blocked on every one of its callers counts, resolved up the chain.
	// When it also runs on a trigger of its own (anything besides
	// workflow_call), that direct run reaches its callees too, so the
	// trigger stays blocked only if the job's own file blocks it as well.
	var blockedOf func(name string) blocked
	blockedOf = func(name string) blocked {
		if b, ok := memo[name]; ok {
			return b
		}
		i, ok := idx[name]
		if !ok || visiting[name] {
			return blocked{}
		}
		j := p.Jobs[i]
		if !slices.Contains(j.Triggers, "workflow_call") {
			return blocked{j.BlockedTriggers, j.EventPolicyEvidence}
		}
		visiting[name] = true
		var out blocked
		for k, c := range j.Callers {
			b := blockedOf(c.Job)
			if k == 0 {
				out.triggers = slices.Clone(b.triggers)
			} else {
				out.triggers = slices.DeleteFunc(out.triggers, func(t string) bool { return !slices.Contains(b.triggers, t) })
			}
			if out.evidence == "" && len(b.triggers) > 0 {
				out.evidence = b.evidence
			}
		}
		out.triggers = slices.DeleteFunc(out.triggers, func(t string) bool {
			return slices.Contains(j.Triggers, t) && !slices.Contains(j.BlockedTriggers, t)
		})
		if len(out.triggers) == 0 {
			out = blocked{}
		}
		visiting[name] = false
		memo[name] = out
		return out
	}
	for i := range p.Jobs {
		for k := range p.Jobs[i].Callers {
			c := &p.Jobs[i].Callers[k]
			if b := blockedOf(c.Job); len(b.triggers) > 0 {
				c.BlockedTriggers = slices.Clone(b.triggers)
				c.EventPolicyEvidence = b.evidence
			}
		}
	}
}

// UnverifiedNote is the note on a finding that keeps its severity because
// the repository's Actions policies could not be read.
const UnverifiedNote = "Plumber couldn't read this repository's Actions policies (admin rights needed), so it couldn't check whether pull_request_target is blocked; see Settings > Actions > Policies."

// BlockedNote is the note on a finding whose pull_request_target an
// Actions policy blocks; evidence names the policy or the default rule.
func BlockedNote(evidence string) string {
	return "pull_request_target is blocked by an Actions policy (" + evidence + ")"
}
