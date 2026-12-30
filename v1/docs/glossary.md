# Glossary

The words of Plumber's domain, one meaning each. The other documents, issues and PRs use these words.

## The result

**Plumber Score**:
The health of a repository's CI/CD, from 0 to 100 points, and its grade.
_Avoid_: score points, rating

**Grade**:
The letter of a Plumber Score, which says who can attack the pipeline. The worst attack path or supply chain exposure
sets it, and the points stay inside its range:

- E, 0 to 30: anyone can reach secrets or releases today.
- D, 31 to 50: a path exists, but it needs something more, or something may block it.
- C, 51 to 70: one compromised third party is enough.
- B, 71 to 89: no way in from outside, but protections are missing.
- A, 90 to 100: nothing significant.

_Avoid_: level

**Gate**:
The lowest Plumber Score that a run accepts, as a grade or in points, set by `min_score`. A run below it fails.
_Avoid_: threshold

**Finding**:
One problem a check found, with its issue code, file and line.
_Avoid_: violation, result, alert

**Fact**:
Something true of the pipeline, with its file and line or the setting it comes from, such as what triggers a job or
which secrets it holds. A fact can be normal. A finding is a problem.
_Avoid_: finding (for this meaning)

**Attack path**:
A chain of facts from an entry an attacker can use to what they reach. A finding is on it when fixing the finding
breaks or weakens one of its steps.
_Avoid_: chain of findings

**Supply chain exposure**:
The same chain as an attack path, except that a third party, such as the owner of an unpinned action, has to be
compromised first. Once that has happened, it is an attack path: E when the version in use is known to be malicious, D
when it has a known vulnerability.
_Avoid_: attack path (for this meaning)

**Stranger**:
Anyone with an account and no rights on the repository. We don't know who they are, only what they can start, such as
an issue, a comment or a pull request from a fork.
_Avoid_: outsider, attacker (for this meaning)

**Entry**:
The step where an attack path starts: who can start it, and how, such as a stranger who opens an issue.

**Link**:
A step that carries the attacker further, such as the text of an issue pasted into a script.

**Goal**:
What an attack path reaches, such as a secret or a release.

**Barrier**:
What stops an attack path or makes it harder, such as a member who must approve the run.

**Severity**:
How serious a finding is in this repository, from what it makes possible: critical on an E path, high on a D path,
medium on a supply chain exposure, low for a weakness, info for a convention.
_Avoid_: criticality, priority

**Weakness**:
A finding on no path and no exposure, where a protection is missing. The grade is B at best.

**Convention**:
A finding about a rule the team chose, such as a required mise task, that gives an attacker nothing. It costs a few
points and never changes the grade.

**Label**:
The id of a problem or an attack in a public list: OWASP CI/CD Top 10 and CWE for a finding, MITRE ATT&CK for a step of
an attack path. It never changes the score.
_Avoid_: tag, category

## What is checked

**Control**:
A topic of the CI/CD configuration, such as `gitlab.ci.image`, that holds checks. Its name is its path in
`.plumber.yaml`, and `--controls` takes it in full.
_Avoid_: rule, policy (for this meaning), CTRL id, controller

**Group**:
The controls of a provider that look at the same thing: `gitlab.ci` and `github.workflow` for what the CI
configuration says, `gitlab.project` and `github.repository` for the project's settings. `--controls gitlab.ci` runs the whole group. A group has no `enabled`. mise has none: `--controls mise` runs the whole block.
_Avoid_: section, category

**Check**:
One verification inside a control, such as `gitlab.ci.image.forbidden_tags`, with its own `enabled` and settings. It names
the needs it reads and builds its policy's input from them.
_Avoid_: sub-control, rule

**Check input**:
What a check gives its policy: the data it reads, shaped in Go, and its settings under `config`. One
per check and run.
_Avoid_: document (for this meaning), context

**Issue code**:
The stable identifier of one kind of finding: the provider, the group, the control and a number, such as `GL-CI-IMAGE-2`.
mise has no group: `MISE-LOCKFILE-5`. It never changes meaning.
_Avoid_: error code, rule id

**Old code**:
The code of the old CLI for the same finding, such as `ISSUE-102`. Only the catalog has it, as a link to the issue code.

**Policy**:
The Rego code of a check, and the source of truth for it: it decides which inputs raise which issue code.
_Avoid_: rule (for the code)

**Capability**:
Something a job does that puts it in scope of the authorized runners check, such as detecting leaked secrets
(`secret_detection`) or reading secrets from a store like Vault (`secrets_access`). Such a job must run on a runner
the settings authorize.
_Avoid_: feature, permission, sensitive job (for the capability itself)

**Recognizer**:
One way to find a capability in a job: a tool, such as `gitleaks`, and the patterns of its images and commands, of a
GitLab job's includes, report types and keywords, or of a GitHub job's actions, permissions and expressions.
_Avoid_: detector, matcher

**mise**:
mise-en-place, the tool that sets up a project's tools and tasks. Its analyzer runs on both providers.
_Avoid_: mise-en-place (in keys and code)

## Where it runs

**Provider**:
The kind of forge a repository lives on: GitHub or GitLab. An analyzer goes through it to send requests to the
repository's API. An offline run has none.
_Avoid_: platform (for this meaning), forge, analyzer

**Workspace**:
The files a run reads: the working directory of an offline run, or a sparse clone of the repository at the commit of
a remote run.
_Avoid_: local provider, offline provider, checkout

**Analyzer**:
The checks of one block of `.plumber.yaml`, under the same name: `github`, `gitlab`, `mise`. A run executes a list of
analyzers and merges their findings into one report and one Plumber Score. The `github` and `gitlab` analyzers run
only on their provider; `mise` runs on both. An analyzer that needs a request sends it through the provider.
_Avoid_: provider (for this meaning), scanner, github-actions, gitlab-ci, gitlab-settings

**Need**:
A piece of data a check reads, such as the resolved pipeline or the project's variables. Each analyzer has its own
set. A run fetches each need of its checks once, whatever the number of checks that read it.
_Avoid_: dependency, requirement, collector

**Document**:
What one analyzer builds from the needs of a run, and its checks read. One per analyzer and run.
_Avoid_: judgment object, context, input (for this meaning)

**GitHub**:
github.com, including GitHub Enterprise Cloud organizations on it.
_Avoid_: GitHub Cloud, public GitHub

**GitHub Enterprise Cloud with data residency**:
GitHub on a `*.ghe.com` host.
_Avoid_: GHE.com, GitHub Cloud

**GitHub Enterprise Server**:
GitHub on any other host, run by its owner.
_Avoid_: GitHub Server, GHES (in user text)

**GitLab**:
gitlab.com or a self-managed GitLab instance. Both have the same API.
_Avoid_: GitLab CE/EE

**Platform**:
Plumber's own service, which stores policies and receives reports in platform mode.
_Avoid_: provider (for this meaning), backend

**Platform mode**:
A run that pushes its report to the platform and reads the platform's verdict.

**Integration**:
The GitHub Action or the GitLab component, the two ways CI runs Plumber.

## A run

**Target**:
The repository a run analyzes: `owner/repo`, `group/subgroup/project`, a URL or a git remote.
_Avoid_: project (for the argument), repo URL

**Ref**:
The branch, tag or commit a run reads, given with `--ref`.
_Avoid_: branch (for this meaning), revision

**Remote run**:
A run that reads the repository through its provider at a ref: the Static, Depth and Settings stages.

**Offline run**:
A run with `--offline`, on the files of the working directory, with no provider, no token and no request. Each analyzer
whose files are there runs, and only the Static stage is read.
_Avoid_: local run

**Origin**:
The `origin` remote of the clone a run starts in. It names the repository when there is no target.

**Stage**:
One of the three parts of a run: Static (the repository's own files), Depth (imports) and Settings.
_Avoid_: level, sanity

**Phase**:
One of the things a run does in order before the evaluation: preflight, source, static analysis, resolve, settings.
_Avoid_: stage (for this meaning)

**Import**:
Code a CI file pulls from elsewhere: an action, a reusable workflow, a GitLab include or component.
_Avoid_: dependency, remote code

**Resolve**:
To read the imports, as deep as they go: level by level on GitHub, merged by the server on GitLab.

**Resolved pipeline**:
A GitLab pipeline as GitLab builds it from the CI file, with includes, components, `extends` and references merged.
The lint API returns it at a commit, and the `gitlab` analyzer checks it.

**Settings**:
What git doesn't carry and the provider's API returns: protections, rulesets, approvals, environments, variables.
_Avoid_: sanity, project config

**Not run**:
A check or an import the run couldn't read, with its reason: offline, for a check that reads settings; a missing
right; or a failed call.
_Avoid_: skipped, passed

**Passed**:
A run that checked everything, with a score at or above the minimum. It exits 0.
_Avoid_: success, clean

**Failed**:
A run that checked everything, with a score below the minimum. It exits 1.
_Avoid_: issues found

**Degraded**:
A run with at least one check or import not run for a reason other than offline. Its score is computed from what
ran, and it exits 3 whatever the score.
_Avoid_: partial, warning

**Fatal**:
A run that stopped before its end: a bug, a bad flag or configuration, a host it can't reach. It exits 2.
_Avoid_: failure, crash

**Preflight**:
The checks before any read: a token, the right to read the repository, a ref that exists, and in platform mode
an OIDC id-token.

## The rewrite

**v0**:
The CLI released today, at the repository root.
_Avoid_: old CLI (in titles), legacy

**v1**:
The rewritten CLI, in `v1/`, released at the switch.
_Avoid_: new CLI (in titles), refactoring

**Step**:
One item of the rewrite order in `project-structure.md`, with its issue and PR.

**Switch**:
Step 13, where the releases start building v1 and v0 is deleted.

**Row**:
One case of a black-box suite: a command, its inputs and its golden file.
_Avoid_: test case, scenario

**Golden**:
The file that holds a row's expected command, exit code, stdout and stderr.
_Avoid_: snapshot, fixture (a fixture is a repository an e2e row reads)
