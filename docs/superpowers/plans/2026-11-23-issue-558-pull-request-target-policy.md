# pull_request_target blocked by Actions policies: implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Drop findings that depend on `pull_request_target` to low, with a note, when the repository's Actions policies block that event for the workflow file. Keep their severity, with a note, when Plumber can't tell.

**Architecture:** A new GitHub API lane reads `actions/policies` into the IR. A resolver marks each job's blocked or unverified triggers. A new gate class (`event_blocked`) makes `triggerGate` treat a blocked `pull_request_target` as "no outsider", so the existing `markGatedFindings` path downgrades 804, 802, 207, 209 and 213. 705 and the 802 `workflow_run` upstream case get a Rego flag that the same function reads.

**Tech Stack:** Go, go-gh `api.RESTClient`, OPA/Rego (`rego.v1`).

**Spec:** `docs/superpowers/specs/2026-11-23-issue-558-pull-request-target-policy-design.md`

## Global Constraints

- Enforcement date of GitHub's default rule: `2026-12-02` (UTC midnight), held in a constant whose comment cites https://github.blog/changelog/2026-11-02-pull_request_target-blocked-by-default-december-2.
- API: `GET repos/{owner}/{repo}/actions/policies?per_page=100` with header `X-GitHub-Api-Version: 2026-03-10`. `has_parents` is left at its default (`true`).
- 401/403/404 and network failures degrade silently to unknown. Other errors are logged at Warn. The run is never marked degraded.
- Every seam honors `PLUMBER_DISABLE_GITHUB_API` (`githubpkg.EnvDisableGitHubAPI`).
- The default rule applies only on github.com (`conf.GithubAPIHost` empty, `github.com` or `api.github.com`; reuse the check at `github/nested_actions.go:156`).
- Findings are never removed. Downgrade means `Data["occurrenceSeverity"] = "low"` plus a note. The finding identity never reads the new keys.
- Note text for a blocked event: `pull_request_target is blocked by an Actions policy (<evidence>)`. Evidence is `policy "<name>" (<source_type>)` or `GitHub default rule`.
- Note text for an unknown decision: `Plumber couldn't read this repository's Actions policies (admin rights needed), so it couldn't check whether pull_request_target is blocked; see Settings > Actions > Policies.`
- Repository preference: leave changes uncommitted for the user to review. The "Commit" steps below run only after the user says go.
- Run the humanizer on docs, comments and commit messages before they are committed.

## Review Focus

1. An org policy (from `has_parents`) whose `workflow_path` excludes this file must not decide it. Covered in Task 3 (`TestResolveEvent_ExcludedPathIgnored`).
2. A job triggered by both `pull_request_target` and `pull_request`, with `pull_request_target` blocked, gets the `event_blocked` gate: `pull_request` is unprivileged and not a classified trigger, and an untrusted expression a fork PR reaches stays outsider through `entryJobGate`. Covered in Task 4 (`TestClassifyGates_BlockedPRTargetWithPullRequest` and the ForkPR control test).
3. A glob written `.github/workflows/*.yml` versus `OriginFile` `.github/workflows/ci.yml`, and the case of `.YML`. Covered in Task 3 (`TestPolicyApplies_Globs`).
4. A scan dated before 2026-12-02 with a readable, empty policy list resolves to unknown, not blocked. Covered in Task 3 (`TestResolveEvent_BeforeEnforcement`).
5. A GHES host with an empty policy list resolves to unknown. Covered in Task 3 (`TestResolveEvent_EnterpriseServer`).

---

### Task 1: Prove GitHub's behavior (experiment branch)

This happens outside the repository, in public view. Ask the user before pushing anything.

**Files:**
- Create in getplumber-examples/github-actions-miscellaneous-knowledge, branch `test/2026-11-23-pull-request-target-policy`: `README.md` (Question, Setup, Expected, Result with run links, Conclusion) and `.github/workflows/prt.yml` (a `pull_request_target` workflow that only echoes).

- [ ] **Step 1:** Write the README with the nine questions of design section 1.
- [ ] **Step 2:** Run each scenario: no policy, an active event policy without `pull_request_target`, two policies, path globs, `evaluate`, `disabled`, and an actor-only policy. Open a PR from a fork each time and record the run (or its absence) and the `actions/policies` response.
- [ ] **Step 3:** After 2026-12-02, re-read `actions/policies` on a public repo with no policy of its own (question 6).
- [ ] **Step 4:** Update the design doc's resolution rules where the results disagree, and tell the user before going on.

Tasks 2 to 7 can start before Step 3: question 6 only decides whether rule 2's inference stays.

### Task 2: Fetch Actions policies

**Files:**
- Create: `github/github_actions_policies.go`, `github/github_actions_policies_test.go`
- Modify: `internal/ir/pipeline.go` (new type and fields)

**Interfaces:**
- Produces `ir.ActionsPolicy{Name, SourceType, Enforcement string; IncludePaths, ExcludePaths, AllowedEvents []string; HasEventRule bool}`.
- Produces `func FetchGitHubActionsPolicies(host, owner, repo string) ([]ir.ActionsPolicy, bool, error)` with the same contract as `FetchGitHubEnvironments` (`github/github_environments.go:67`).
- Produces new `ir.NormalizedPipeline` fields: `ActionsPolicies []ActionsPolicy` (`json:"actionsPolicies,omitempty"`), `ActionsPoliciesKnown bool`, and `ActionsPoliciesChecked bool` (true when the lane ran, false under `PLUMBER_DISABLE_GITHUB_API`).

- [ ] **Step 1: Write the failing tests**, modeled on `github/github_environments_test.go` with `swapRESTClient`:
  - `TestFetchGitHubActionsPolicies_MapsEventRule`: one active repo policy, `conditions.workflow_path.include: [".github/workflows/a.yml"]`, rule `restrict_action_events` with `allowed_events: ["push","pull_request"]`. Expect one policy, `Enforcement "active"`, `HasEventRule true`, `AllowedEvents` equal to that list, `IncludePaths` equal to that list, and `known true`.
  - `TestFetchGitHubActionsPolicies_SendsAPIVersion`: the handler asserts `r.Header.Get("X-GitHub-Api-Version") == "2026-03-10"`.
  - `TestFetchGitHubActionsPolicies_Paginates`: two pages through the `Link` header give two policies.
  - `TestFetchGitHubActionsPolicies_NotFoundIsUnknown` and `_ForbiddenIsUnknown`: `nil, false, nil`.
  - `TestFetchGitHubActionsPolicies_ServerErrorReturnsError`: 500 gives `known false` and a non-nil error.
  - `TestFetchGitHubActionsPolicies_ActorOnlyPolicy`: a `restrict_actions_actors` rule only gives `HasEventRule false`.
- [ ] **Step 2: Run** `go test ./github -run TestFetchGitHubActionsPolicies` and confirm it fails (undefined function).
- [ ] **Step 3: Implement.** Copy the environments loop (`maxLanePages`, `nextPageLink`, `isUnauthorized`/`isNotFound`/`isNetworkFailure`, `logRefusedLane("actions policies", …)`). `rest.Request` can't set headers, so build the request with `rest.Do`/`DoWithContext` on an `http.NewRequest`, or create a client with `api.ClientOptions{Headers: …}`; whichever is used, the test from Step 1 pins it. Take the `conditions` JSON shape from https://docs.github.com/rest/actions/policies.
- [ ] **Step 4: Run** `go test ./github -run TestFetchGitHubActionsPolicies` and confirm it passes.
- [ ] **Step 5: Commit** (after the user's go): `feat(github): read repository Actions policies`

### Task 3: Resolve each job's `pull_request_target`

**Files:**
- Create: `internal/ir/event_policy.go`, `internal/ir/event_policy_test.go`
- Modify: `internal/ir/pipeline.go` (`Job` and `ReusableCaller` fields), `control/task_github.go` (seam, enrich, calls on both paths)
- Test: `control/task_github_actions_policies_test.go`

**Interfaces:**
- Consumes `ir.ActionsPolicy` and the pipeline fields from Task 2.
- Produces `var PullRequestTargetDefaultBlock = time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)`.
- Produces `type EventDecision struct{ Status string /* "allowed"|"blocked"|"unknown" */; Evidence string }`.
- Produces `func ResolveEvent(policies []ActionsPolicy, known, public, githubDotCom bool, now time.Time, workflowPath, event string) EventDecision`.
- Produces `func PolicyApplies(p ActionsPolicy, workflowPath string) bool`.
- Produces `func ApplyEventPolicies(p *NormalizedPipeline, githubDotCom bool, now time.Time)`, which fills the new `Job` fields `BlockedTriggers []string` (`json:"blockedTriggers,omitempty"`), `UnverifiedTriggers []string` (`json:"unverifiedTriggers,omitempty"`) and `EventPolicyEvidence string` (`json:"eventPolicyEvidence,omitempty"`), plus `ReusableCaller.BlockedTriggers []string`.
- Produces in `control/task_github.go` the seam `var fetchGitHubActionsPolicies = func(host, owner, repo string) ([]ir.ActionsPolicy, bool, error)` and `func enrichGitHubActionsPolicies(l *logrus.Entry, pipeline *ir.NormalizedPipeline, host, owner, repo string)`.

- [ ] **Step 1: Write the failing table test** `TestResolveEvent` in `event_policy_test.go`. Use `now := time.Date(2026,12,3,0,0,0,0,time.UTC)`, path `.github/workflows/a.yml`, event `pull_request_target`:

| case | policies | known | public | dotcom | expect |
|---|---|---|---|---|---|
| active policy allows | active, event rule, allowed `[pull_request_target]` | t | t | t | allowed, `policy "p" (repository)` |
| active policy omits | active, event rule, allowed `[push]` | t | t | t | blocked, `policy "p" (repository)` |
| two policies, one omits | both active, allowed `[pull_request_target]` and `[push]` | t | t | t | blocked |
| default rule | none | t | t | t | blocked, `GitHub default rule` |
| private, none | none | t | f | t | unknown |
| evaluate only | evaluate, event rule omitting it | t | t | t | unknown |
| disabled only | disabled, event rule | t | t | t | unknown |
| actor-only active | active, `HasEventRule false` | t | t | t | unknown |
| unreadable | nil | f | t | t | unknown |

  Separate tests:
  - `TestResolveEvent_BeforeEnforcement`: the default-rule case with `now = 2026-12-01T23:59:59Z` gives unknown.
  - `TestResolveEvent_EnterpriseServer`: the default-rule case with `dotcom false` gives unknown.
  - `TestResolveEvent_ExcludedPathIgnored`: an active policy omitting the event with `ExcludePaths: [".github/workflows/a.yml"]`, public, gives blocked by `GitHub default rule` (no policy applies).
  - `TestPolicyApplies_Globs`: empty include matches everything; `.github/workflows/*.yml` matches `.github/workflows/ci.yml` but not `.github/workflows/sub/ci.yml`; `**` matches both; exclude wins over include. The case rule follows the experiment, defaulting to case-sensitive.
- [ ] **Step 2: Write the failing test** `TestApplyEventPolicies`:
  - A blocked job whose triggers are `[pull_request_target, issue_comment]` gets `BlockedTriggers == ["pull_request_target"]` and evidence set.
  - A job on a public repo with `ActionsPoliciesChecked true` and `ActionsPoliciesKnown false` gets `UnverifiedTriggers == ["pull_request_target"]`. With `ActionsPoliciesChecked false` (API disabled), or with readable policies that leave the decision unknown (before enforcement, `evaluate` mode), it gets nothing: the note is about unreadable policies.
  - A reusable job whose caller is that blocked job gets `Callers[0].BlockedTriggers == ["pull_request_target"]`.
  - Jobs without the trigger stay untouched.
- [ ] **Step 3: Run** `go test ./internal/ir -run 'TestResolveEvent|TestPolicyApplies|TestApplyEventPolicies'` and confirm it fails.
- [ ] **Step 4: Implement** the resolver following design section 3. Rule 1 counts only `active` policies with `HasEventRule` that `PolicyApplies`. Rule 2 requires that no policy applies at all, of any enforcement or rule type. Use `path.Match` per segment plus `**` handling. A caller's blocked triggers come from the calling job looked up by name in `p.Jobs`.
- [ ] **Step 5: Wire the lane.** Add the seam (with the disable check, like `fetchGitHubEnvironments` at `control/task_github.go:32`) and `enrichGitHubActionsPolicies`, which sets `ActionsPolicies`, `ActionsPoliciesKnown` and `ActionsPoliciesChecked`, then calls `ir.ApplyEventPolicies(pipeline, githubDotCom(host), time.Now())`. Call it after `enrichGitHubDefaultToken` on the local path (`:512`) and the remote path (`:669`); both run before `ir.ClassifyGates`. The test `control/task_github_actions_policies_test.go` replaces the seam, as `control/task_github_environments_test.go:15` does, and asserts both paths set `BlockedTriggers`.
- [ ] **Step 6: Run** `go test ./internal/ir ./control -run 'EventPolic|ActionsPolicies'` and confirm it passes.
- [ ] **Step 7: Commit** (after the user's go): `feat: resolve pull_request_target against Actions policies`

### Task 4: The `event_blocked` gate

**Files:**
- Modify: `internal/ir/gates.go` (class), `internal/ir/gates_pass.go` (`gateStrength`, `triggerGate`), `policies/situation/situation.rego:86` (`_gate_ranks`), `control/actor.go` (`noOutsiderGate`, `gateNoteFor`)
- Test: `internal/ir/gates_test.go`, `control/actor_test.go`

**Interfaces:**
- Consumes `Job.BlockedTriggers` and `Job.EventPolicyEvidence` (Task 3).
- Produces `ir.GateEventBlocked GateClass = "event_blocked"` with rank 3 in both rank tables, and `func BlockedNote(evidence string) string` in `internal/ir/event_policy.go`, which returns the Global Constraints text.

- [ ] **Step 1: Write the failing tests:**
  - `TestClassifyGates_BlockedPRTarget`: a job with only `pull_request_target` in `BlockedTriggers` gets `Gate.Class == GateEventBlocked` and `Gate.Reason == BlockedNote("GitHub default rule")`.
  - `TestClassifyGates_BlockedPRTargetWithPullRequest`: triggers `[pull_request_target, pull_request]` with `pull_request_target` blocked; the gate is `GateEventBlocked` (`pull_request` is not a privileged trigger).
  - `TestClassifyGates_BlockedPRTargetReusableCallee`: a callee of a blocked caller gets `GateEventBlocked`.
  - In `control/actor_test.go`, `TestMarkGatedFindings_EventBlocked` runs over codes ISSUE-804, 802, 207, 209 and 213, each with a job gated `event_blocked`, and expects `occurrenceSeverity == "low"` and `gateNote == BlockedNote(...)`.
  - Extend the existing ranks consistency test (Go `gateStrength` vs `_gate_ranks`) if it lists classes.
- [ ] **Step 2: Run** `go test ./internal/ir ./control -run 'BlockedPRTarget|EventBlocked'` and confirm it fails.
- [ ] **Step 3: Implement.** At the top of `triggerGate`: when `slices.Contains(job.BlockedTriggers, trigger)`, return `Gate{Class: GateEventBlocked, Reason: BlockedNote(job.EventPolicyEvidence)}`. `noOutsiderGate` returns true for the class, and `gateNoteFor` returns `g.Reason` for it. Grep for other switches on gate classes (`same_repo`, `no_outsider`) in Go and Rego and add the class where the strong classes are listed.
- [ ] **Step 4: Run** `go test ./internal/ir ./control ./policies/...` and confirm it passes.
- [ ] **Step 5: Commit** (after the user's go): `feat: treat a policy-blocked pull_request_target as a gate`

### Task 5: 705 and the 802 upstream case

**Files:**
- Modify: `policies/cache_poisoning.rego`, `policies/dangerous_triggers.rego`, `control/actor.go` (`markGatedFindings`)
- Test: `policies/rules_test.go`, `control/actor_test.go`

**Interfaces:**
- Consumes `job.blockedTriggers`, `job.eventPolicyEvidence` and `callers[].blockedTriggers` from the Rego input (Task 3).
- Produces finding data `"triggersBlocked": true` and `"blockedEvidence": <string>` on ISSUE-705 and ISSUE-802.

- [ ] **Step 1: Write the failing policy tests** in `policies/rules_test.go`. Scan the fixture, then set the IR fields by hand before evaluating, as `TestIssue804_ForkGuardDowngradesNeverSuppresses` (line 5957) does with the in-memory engine:
  - `TestIssue705_BlockedTriggersFlag`: `violation_pull_request_target_write.yml` with `BlockedTriggers = ["pull_request_target"]` still emits ISSUE-705, with `triggersBlocked == true`. `violation_mixed_push_issue_comment.yml` has no flag.
  - `TestIssue705_BlockedCallerFlag`: `reusable_low_trust_caller` with the caller blocked gets the flag only if every risky trigger is blocked.
  - `TestIssue802_UpstreamBlockedFlag`: new fixture dir `policies/testdata/ISSUE-802/github/workflow_run_upstream_prt_only/` (upstream on `pull_request_target`, downstream on `workflow_run` checking out `head_sha`). With the upstream job's `pull_request_target` blocked, ISSUE-802 is still emitted with `triggersBlocked == true`. When the upstream also has `pull_request`, there's no flag.
- [ ] **Step 2: Write the failing control test** `TestMarkGatedFindings_TriggersBlockedFlag`: a finding with `triggersBlocked: true, blockedEvidence: "GitHub default rule"` and no gate ends with `occurrenceSeverity "low"` and `gateNote == ir.BlockedNote("GitHub default rule")`.
- [ ] **Step 3: Run** `go test ./policies ./control -run 'BlockedTriggersFlag|BlockedCallerFlag|UpstreamBlockedFlag|TriggersBlockedFlag'` and confirm it fails.
- [ ] **Step 4: Implement.**
  - 705: a risky trigger counts as blocked when it's in `job.blockedTriggers`, or, when it comes from a caller, in that caller's `blockedTriggers`. Set the flag when all risky triggers are blocked.
  - 802: set the flag when the finding's triggers are only `workflow_run` and every untrusted upstream event of every upstream is in that upstream job's `blockedTriggers`. `_trusted_trigger` and the upstream's trigger list are left as they are.
  - In `markGatedFindings`, handle `truthy(f.Data["triggersBlocked"])` before the entry-kind check, since 705 is not trigger-gated.
- [ ] **Step 5: Run** `go test ./policies ./control` and confirm it passes, including `control/codes_rego_severity_test.go`.
- [ ] **Step 6: Commit** (after the user's go): `feat: downgrade 705 and 802 upstream findings when pull_request_target is blocked`

### Task 6: The unknown note and its rendering

**Files:**
- Modify: `control/actor.go` (new `markEventPolicyNotes`), `control/task.go:407` (call it after `markGatedFindings`), `cmd/render_details.go:76-80,613`, `cmd/analyze_gitlab.go:1902`
- Test: `control/actor_test.go`, `cmd/render_details_test.go` (or the existing render test file)

**Interfaces:**
- Consumes `Job.UnverifiedTriggers` (Task 3).
- Produces `func markEventPolicyNotes(findings []opaengine.Finding, p *ir.NormalizedPipeline)`, finding data `"eventPolicyNote"`, and a render field `EventPolicyNote string` next to `GateNote`.

- [ ] **Step 1: Write the failing tests:**
  - `TestMarkEventPolicyNotes`: an ISSUE-804 finding on a job with `UnverifiedTriggers ["pull_request_target"]` gets `eventPolicyNote` equal to the Global Constraints text, and its severity data is untouched.
  - A finding already downgraded (`occurrenceSeverity "low"`) gets no note, and neither does an ISSUE-102 finding on the same job.
  - The render test asserts the note line is printed under the finding, as `GateNote` is.
- [ ] **Step 2: Run** the tests and confirm they fail.
- [ ] **Step 3: Implement.** The code set is {ISSUE-804, 802, 207, 209, 213, 705}. Map `Data["eventPolicyNote"]` next to `gateNote` at `cmd/analyze_gitlab.go:1902` and print it at `cmd/render_details.go:613`. Check that the JSON and SARIF outputs carry finding `Data` through. If one drops it, add the key there too and list that in the task report.
- [ ] **Step 4: Run** `go test ./control ./cmd` and confirm it passes.
- [ ] **Step 5: Commit** (after the user's go): `feat: note findings whose pull_request_target status can't be checked`

### Task 7: Docs and full verification

**Files:**
- Modify: `docs/GITHUB_ISSUES.md` (ISSUE-804 section near :1786 including the stale text at :1826-1834; sections for 802, 207, 209, 213 and 705), `defaultConfig/.plumber.yaml:1152-1156` (and the root `.plumber.yaml` copy if it has the same comment), the token permissions section of the docs (grep `Administration` / `permissions` under `docs/` and `README.md`)

- [ ] **Step 1:** Add one paragraph per finding saying it drops to low when an Actions policy blocks `pull_request_target`, and add the admin-rights requirement to the token docs. Fix the two stale texts.
- [ ] **Step 2:** Run the humanizer on the changed prose.
- [ ] **Step 3: Run the whole suite:** `make test` (or `go test -race ./...`) and `golangci-lint run`. Expect everything to pass.
- [ ] **Step 4: Manual check on the scratch repo** (admin): `make build`, then scan https://github.com/getplumber-examples/cli-working-lab with a branch holding a `pull_request_target` + head checkout workflow, with `--verbose`. Before 2026-12-02, expect ISSUE-804 critical with no note (policies readable, rule 2 not yet in force). With the clock injected or after the date, expect low with `GitHub default rule`. Scan `getplumber/plumber` (maintain only) and expect the unknown note on any such finding.
- [ ] **Step 5: Commit** (after the user's go): `docs: explain the pull_request_target policy downgrade`. The PR body carries `Closes #558`.
