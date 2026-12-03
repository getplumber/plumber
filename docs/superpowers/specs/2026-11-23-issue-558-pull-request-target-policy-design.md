# Issue #558: `pull_request_target` blocked by GitHub Actions policies

## Intent

GitHub Actions policies (GA 2026-09-17) decide whether an event may start a workflow run at all.
From 2026-12-02, a default rule blocks `pull_request_target` on every public github.com repository
that has no applicable event policy ([changelog 2026-11-02](https://github.blog/changelog/2026-11-02-pull_request_target-blocked-by-default-december-2)).
The date was originally November 2, which is the date the issue mentions. GitHub moved it on October 21
([GA changelog 2026-09-17](https://github.blog/changelog/2026-09-17-workflow-execution-protections-in-github-actions-generally-available/)),
and the [2026-12-02 changelog](https://github.blog/changelog/2026-12-02-github-actions-will-block-pull-request-target-by-default-in-affected-public-repo/)
confirms the new date.
On those repositories, Plumber findings that depend on `pull_request_target` are false positives:
the job they describe can no longer run.

Plumber reads the repository's Actions policies to decide whether `pull_request_target` can start each workflow.
When the event is blocked, the findings drop to low. When it's allowed, or when Plumber can't tell, they keep their severity.

## Goals

- Decide, for each workflow file, whether `pull_request_target` can start it: allowed, blocked or unknown,
  from the Actions policies only, with the policy that decided it.
- Blocked: every finding the job reaches only through `pull_request_target` drops to low, with a note naming the
  policy. This covers ISSUE-804, 802 (including its `workflow_run` upstream case), 207, 209, 213 and 705.
- Unknown, on a public repository: the finding keeps its severity and gets a note saying that reading Actions
  policies needs admin rights on the repository, and pointing to Settings > Actions > Policies.

## Non-goals

- Run history as evidence. It was considered and dropped: a run that fails to start doesn't say why.
- Other events a custom policy may block (`workflow_dispatch`, `issue_comment`…). The model is per event, so they can be added later.
- Other protections that can also stop a run: actor rules (`restrict_actions_actors`), "Require lockfile" and
  "Require actions to be pinned to a full-length commit SHA".
- GitHub Enterprise Server: the default rule doesn't apply there.
- GitLab.

## Anti-goals

- Hiding a real critical. A repository whose owner allowed `pull_request_target` again must keep its critical.
  Without a readable policy, the finding stays critical.
- Removing findings. The owner can turn the event back on, so the finding stays in the report at low with its reason.
- A scan that fails or is marked degraded because the policies can't be read.

## Facts this rests on

- `GET /repos/{o}/{r}/actions/policies` (`X-GitHub-Api-Version: 2026-03-10`, `has_parents=true` by default, which
  includes organization and enterprise policies that apply to this repository) lists policies with `enforcement`
  (`disabled|active|evaluate`), `source_type` (`Repository|Organization|Enterprise`), `conditions` (`workflow_path`
  include/exclude) and `rules[]`. `restrict_action_events` carries `parameters.allowed_events[]`.
  An empty `include` means every workflow that no `exclude` pattern matches, and `~ALL` is allowed only in `include`.
- Reading it needs admin. The REST docs don't name the permission. With maintain rights, `getplumber/plumber` returns 404. With admin,
  `getplumber-examples/cli-working-lab` returns `{"total_count":0,"policies":[]}`.
- The default rule isn't listed. That public repo had no policy in the response on 2026-11-23, and still had none
  on 2026-12-02, the enforcement date. So Plumber has to infer the rule.
- The docs say the default rule doesn't apply to private or internal repositories, or to GitHub Enterprise Server.
  It doesn't replace an applicable event policy the owner already configured.
- A blocked event creates a failed run with an error annotation, such as "Event 'workflow_dispatch' is not allowed to
  trigger Actions workflows. Workflow file: '.github/workflows/0-welcome.yml'." In evaluate mode the run goes through,
  and policy insights record it.
- The docs and the changelogs disagree on scope. The securely-using-pull_request_target page enforces the rule
  "for affected repositories that were using the default `pull_request_target` policy before general availability".
  The 2026-11-02 changelog says "all public repositories". Experiment item 10 checks a repository created after GA.
- During the 2026-11-16 brownout, vercel/next.js and facebook/react `pull_request_target` runs failed to start,
  while nodejs/node's runs succeeded. So some public repos do allow the event again, and Plumber must not assume the default rule.

## Approaches

- A. A blocked trigger counts as a gate (chosen). `ir.triggerGate` returns a "no outsider" gate for a blocked
  `pull_request_target`, and the existing gate machinery handles the downgrade, the note, attack paths and reusable callers.
- B. Remove blocked triggers from the IR before policies run. This is simpler, but findings vanish instead of dropping
  to low with a reason. Rejected.
- C. Pass `blocked_events` to Rego and change each policy. That puts the same logic in six policies plus the situation layer. Rejected.

## Design

### 1. Experiment first

Add a branch `test/2026-11-23-pull-request-target-policy` to
getplumber-examples/github-actions-miscellaneous-knowledge with the usual README
(Question, Setup, Expected, Result with run links, Conclusion). It should answer:

1. Does an active event policy without `pull_request_target` stop a `pull_request_target` run of the files it targets?
2. With several applicable policies, must the event be allowed by all of them, or by any one?
3. How do the `workflow_path` include/exclude globs match (`.github/workflows/x.yml`, `**`)?
4. Does `evaluate` mode leave runs untouched?
5. Which permission reads `actions/policies` (fine-grained token scope, `GITHUB_TOKEN`)?
6. After 2026-12-02, does the default rule appear in `actions/policies` of a public repo with no policy of its own?
   If it does, rule 2 below becomes a plain read of that policy. Answered on 2026-12-02 for `cli-working-lab`:
   it doesn't appear. Check again once the run in item 10 fails.
7. Which policies lift the default rule on a public repo: an `evaluate` or `disabled` event policy, or an active
   policy that has only actor rules? Answered on 2026-12-03 in
   [Exypte/pull-request-target-default-rule](https://github.com/Exypte/pull-request-target-default-rule): any policy
   with a Restrict events rule lifts it for every workflow file, whether active, evaluate or disabled, and whatever
   files it targets, even none. A policy with no rules doesn't.
8. For a reusable workflow called from a `pull_request_target` workflow, does GitHub check the policy against the
   caller's path only, or also against the called workflow's own path? Plumber currently decides by the caller's file.
9. Does a repo-admin token see organization and enterprise policies in the repository listing (`has_parents=true`)?
10. Is a public repository created after GA (2026-09-17), with no policy, blocked from 2026-12-02? Answered on
    2026-12-03: yes. `must-be-delete` and `Exypte/pull-request-target-default-rule`, both created that day, were blocked.
    `github-actions-miscellaneous-knowledge` ran because it had a Restrict events policy (item 7).

The fixtures cite the branch and run. The resolution rules below change if the results disagree with them.

### 2. Policies lane (`github/`, `control/task_github.go`, `internal/ir/`)

This follows the environments lane: a fetch in `github/github_environments.go:67`, a seam at `control/task_github.go:32`,
and an enrich step at `:148`, called on both the local (:509) and remote (:664) paths before `ir.MarkInert` / `ir.ClassifyGates`.

- `github/github_actions_policies.go`: `FetchGitHubActionsPolicies` (paginated, `has_parents=true`).
  403/404 means unknown, other errors are returned, and the run is never degraded.
- The seam returns nothing under `PLUMBER_DISABLE_GITHUB_API`, matching the other lanes.
- IR (`internal/ir/pipeline.go`): `EventStatus map[string]map[string]EventDecision`, keyed by workflow path and then by event,
  with `EventDecision{Status: allowed|blocked|unknown, Evidence string}`, plus `ActionsPoliciesKnown bool`.

### 3. Resolving one workflow file

These rules apply to `pull_request_target` on github.com, in order. The first one that decides wins.

1. Policies readable, an active applicable event policy exists (`workflow_path` matches): allowed if the event is
   in `allowed_events`, otherwise blocked. Evidence: the policy name and its `source_type`, lowercased
   (`policy "<name>" (repository|organization|enterprise)`).
   With several policies, the event must be allowed by all of them (pending experiment item 2).
2. Policies readable, no policy in the listing has a Restrict events rule (whatever its mode or targeted files),
   repository public, scan date ≥ 2026-12-02: blocked by GitHub's default rule. Evidence: "GitHub default rule".
   If experiment item 6 shows the rule is listed, rule 1 reads it and this inference goes.
   A Restrict events policy anywhere in the repository lifts the default rule for every file (experiment item 7),
   so a file no active one targets is unknown. A policy without a Restrict events rule is ignored here.
3. Otherwise unknown: policies unreadable, the API disabled, a public repo before enforcement with no active event
   policy, a private repo with no active event policy.

The enforcement date is a constant whose comment cites the changelog. The scan clock can be injected for tests.

### 4. The gate (`internal/ir/gates_pass.go`)

- In `triggerGate`: when `trigger == "pull_request_target"` and the decision for the job's workflow path is blocked,
  return `Gate{Class: GateNoOutsider, Reason: "pull_request_target is blocked by an Actions policy (<evidence>)"}`.
- `triggersGate` keeps the weakest gate across triggers, so a job that also listens on `issue_comment` keeps that
  trigger's gate and its severity.
- A reusable workflow is decided by its caller's file: `callGate` reads the caller job's gate, which uses the caller's path.
- With that gate in place, `markGatedFindings` (`control/actor.go:183`) drops 804, 802, 207, 209 and 213 to low with a
  `gateNote` (`gateNoteFor`), and the finding anchors no attack path.

### 5. The cases the gate doesn't reach

- 705 cache poisoning (`EntryPoisonedCache`, its own actor): the policy sets `Data["triggersBlocked"]` and
  `Data["blockedEvidence"]` when every risky trigger, its own or inherited from a caller, is blocked.
  `markGatedFindings` drops it to low with the same note, and the finding anchors no attack path.
- 802 `workflow_run` upstream (`policies/dangerous_triggers.rego:91,120-141`): the downstream job's trigger is
  `workflow_run`, so the gate doesn't apply. Dropping blocked triggers from the upstream's trigger list would make
  `_trusted_trigger` true and remove the finding, which is the rejected approach B. It would also change what other
  policies and `ClassifyGates` see. Instead, the enrich step exposes the blocked events in a separate input field.
  The rule still emits the finding and sets the same `triggersBlocked` flag when its only trigger is `workflow_run`
  and no upstream it relies on has an open untrusted event. Only `pull_request_target` can count as blocked:
  a `pull_request` or `workflow_run` upstream really does make the head fork-controlled. `markGatedFindings`
  drops it to low with the note, the same way as 705. The upstream's own trigger list is left untouched.

### 6. The unknown note

On a public repository, when the decision is unknown because the policies couldn't be read (the scan reached
GitHub, not under `PLUMBER_DISABLE_GITHUB_API`, and the endpoint refused), findings that depend on `pull_request_target` keep their severity and get
`Data["eventPolicyNote"]`. Example: "Plumber couldn't read this repository's Actions policies (admin rights needed),
so it couldn't check whether pull_request_target is blocked; see Settings > Actions > Policies."
It is rendered wherever `gateNote` is rendered. The finding identity never reads it.

### 7. Docs

- `docs/GITHUB_ISSUES.md`: ISSUE-804 section (:1786), plus 802, 207, 209, 213 and 705, each with a line on the downgrade.
  Also fix the stale "not flagged" text at :1826-1834.
- Document the admin requirement wherever token permissions are documented.
- The `defaultConfig/.plumber.yaml:1152-1156` comment, which still says 802 flags `pull_request_target`.

## Tests

- `github/`: an httptest mock modeled on `github/github_environments_test.go`, covering pagination, 403/404 to unknown,
  and other statuses returning an error.
- `internal/ir/`: resolution table tests (each rule, ordering, the date boundary, private, GHES host, evaluate/disabled/actor-only
  policies) and gate tests in `gates_test.go`.
- `control/`: downgrade and note tests in `actor_test.go` for each finding, including a job with a second trigger and a reusable callee.
- `policies/`: an 802 upstream fixture under `policies/testdata/ISSUE-802/`.
- Fixtures cite the experiment branch and runs.

## My calls (for review)

- Several policies: the event must be allowed by all of them, pending the experiment.
- The default rule is inferred for every public github.com repository with no applicable policy, following the
  2026-11-02 changelog, although the docs limit enforcement to repositories that had the default policy before GA
  (decided 2026-12-02). If experiment item 10 shows a newer repository isn't blocked, a real critical shows as low there.
  Three fork runs on 2026-12-02 and 2026-12-03 weren't blocked on a repository created after GA
  ([test README](https://github.com/getplumber-examples/github-actions-miscellaneous-knowledge/tree/test/2026-12-02-pull-request-target-policy)).
  The inference stays (decided 2026-12-03), and the test runs again before the PR ships.
  Update the same day: that repository wasn't blocked because it had a Restrict events policy. Rule 2 now requires
  that no policy has one, and eight scenarios in `Exypte/pull-request-target-default-rule` match Plumber's verdict.
- A file no active Restrict events policy targets, in a repository that has one, is unknown rather than allowed.
  It runs in practice, so the finding keeps its severity either way.
- The 802 upstream case keeps its finding: a separate input field plus a downgrade, not a trimmed trigger list.
- The unknown note appears only on public repositories and only when the scan reached GitHub.
- The note is a new data key rather than a reused `gateNote`, because `gateNote` means "downgraded".

## Left to the builder

- Names of the types and functions.
- Glob matching for `workflow_path`, following the experiment.
- Where the note renders in each output format (CLI, JSON, SARIF, MR comment).
