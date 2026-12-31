# Configuration reference

The keys of `.plumber.yaml`, as the Go types of `internal/config` read them. Change this page in the PR that
adds, removes or changes a key.

Every key is snake_case. Keys are read case-insensitively, so `GitHub` reads as `github`. An unknown key is an
error that gives the right spelling, suggests the closest key or lists the valid ones. A file is read on top of
the built-in default, so a key it leaves out keeps its default value, and a list in the file replaces the
default one ([ADR 0015](decisions/0015-every-file-overlays-the-default.md)). A null value or an empty section is
ignored. A value of another type is an error: `"true"` and `0` are not booleans
([ADR 0010](decisions/0010-decode-the-configuration-with-mapstructure.md)). A YAML error names the file. `version` is required and must be the string
`"3.0"`. A file of the old CLI is an error that points to `plumber config migrate`.

A pattern that isn't a valid glob or regular expression is an error that names its key. So is a check that is on and
requires nothing, such as `required_actions` without `required` or `required_groups`.

`analyze` and `config validate` read the file that `-c` names. Otherwise they look for `.plumber.yaml` in the
working directory, then in each parent directory. `analyze` runs on the built-in default when there is none;
`config validate` reports an error.

A control, such as `gitlab.ci.image`, holds checks, such as `gitlab.ci.image.forbidden_tags`. Both
have an `enabled` key, and a check runs when its control and the check itself are on
([ADR 0013](decisions/0013-one-control-per-topic.md)). The `mise` block has one too, and a
file that has the block must say it.

## Config

The top level of the file.

| Key | Type | Description |
|---|---|---|
| `version` | string | The version of the file's format. |
| `analyze` | Analyze | The options that decide what a run checks. |
| `github` | github.Github | The GitHub controls. |
| `gitlab` | gitlab.Gitlab | The GitLab controls, and the CI file of an offline run. |
| `mise` | mise.Mise | The mise-en-place controls, on both providers. |
| `capabilities` | list of Capability | Declares the capabilities a run recognizes in the pipeline, on top of the built-in ones. |

## Analyze

The analyze option that has a key: how strict the score gate is. A flag wins over the file, and an empty flag counts as unset. A flag replaces the whole key. Every other option of `analyze` is a flag only.

| Key | Type | Description |
|---|---|---|
| `min_score` | integer or letter | The lowest Plumber Score that passes: a whole number from 0 to 100, or a letter from A to E, which is the lowest number of its [range](understand-the-score.md). The flag is --min-score. With none, a run needs 100 points, so any finding fails. |

## Capability

Capability names a capability and the recognizers that find it in a pipeline. A declared capability replaces the built-in one of the same name, and the others stay. A job has a capability when one of its recognizers matches, and the first that matches gives the tool. A pattern is a glob, case-sensitive: `*` matches any run of characters, `/` included, `?` one character, `[...]` a class (`[!...]` or `[^...]` the others), and `\` makes the next character literal. In a class, `\` and `[` are plain characters, and so is a `-` that isn't between two others. A `[` that nothing closes is a plain character. An image is compared as registry/name, without its tag or digest, with `docker.io` when it names no registry. `commands` matches each line of a job's scripts, and each command the shell runs in them: one inside `if` or `$(...)`, in the string of `sh -c` or in a heredoc, and a command split over lines with `\`, joined. A script that isn't valid shell, such as PowerShell, is read line by line only. `commands` also matches the commands of the shell scripts a job runs, a relative `.sh` or `.bash` file of the repository up to 256 KiB; a remote run reads each one through the API, once, when a check looks for capabilities. A script that is larger, or that the run fails to read, isn't checked, and a warning names it.

A file is an error when it declares more than 50 capabilities, the same name twice, more than 32 recognizers in one, a recognizer with no pattern, more than 64 patterns in one field, a pattern over 256 bytes or with a control character, or a pattern that isn't a glob, such as `[z-a]` or one that ends with a lone `\`.

| Key | Type | Description |
|---|---|---|
| `name` | string | The capability's name: 1 to 64 lowercase letters, digits, underscores or hyphens. |
| `recognizers` | list of Recognizer | Recognizers that each find the capability by one or more patterns. |

## Recognizer

Recognizer finds a capability by the patterns of its fields. It carries at least one pattern.

| Key | Type | Description |
|---|---|---|
| `tool` | string | The name of the tool the recognizer reports. |
| `images` | list of strings | Patterns of container images. |
| `commands` | list of strings | Patterns of script commands. |
| `gitlab_report_types` | list of strings | GitLab artifact report types. |
| `gitlab_include_template` | list of strings | Patterns of GitLab templates the pipeline includes. |
| `gitlab_include_component` | list of strings | Patterns of GitLab components the pipeline includes. |
| `gitlab_include_project` | list of strings | Patterns of GitLab projects the pipeline includes files from. |
| `gitlab_keywords` | list of strings | Patterns of the keywords a GitLab job sets itself, such as secrets or id_tokens. A keyword inherited from default isn't read. |
| `github_actions` | list of strings | Patterns of the actions and reusable workflows a GitHub job uses, without their @ref. |
| `github_permissions` | list of strings | Patterns of a GitHub job's token permissions, written scope:level, such as id-token:write. |
| `github_expressions` | list of strings | Patterns of the contexts a GitHub job's expressions read, such as secrets.VAULT_TOKEN. |

## `github`

The GitHub controls, in two groups: `workflow` for what the workflows say, and `repository` for the settings of the
repository. A group has no `enabled` key.

## `github.workflow`

### `github.workflow.container`

Where the jobs' container images come from and how they are referenced.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the control on or off. On by default. |

#### `github.workflow.container.forbidden_tags`

Flags container images referenced by mutable or forbidden tags (such as latest) and, when configured, requires images to be pinned by digest.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the check on or off. On by default. |
| `tags` | list of strings | List of forbidden tags, such as latest or dev. |
| `must_be_pinned_by_digest` | bool | When true, all images must use immutable digest references, taking precedence over the forbidden tags list. |
| `exempt_images` | list of strings | Images exempt from both the forbidden-tag and the digest checks while they use one of the forbidden tags, matched on registry/name without tag or digest (glob patterns). |

### `github.workflow.services`

The services the jobs start.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the control on or off. On by default. |

#### `github.workflow.services.docker_in_docker`

Flags CI/CD jobs that use a Docker-in-Docker service, or that configure it with an insecure, TLS-disabled daemon.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the check on or off. On by default. |
| `detect_insecure_daemon` | bool | When true, also flags insecure daemon configuration in jobs that use a Docker-in-Docker service. |

### `github.workflow.env`

The environment variables the workflows set.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the control on or off. On by default. |

#### `github.workflow.env.debug_trace`

Detects pipelines that enable CI debug tracing, which prints masked variable values into job logs.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the check on or off. On by default. |
| `forbidden_variables` | list of strings | CI/CD variable names that must not be set to true. The default is ACTIONS_STEP_DEBUG and ACTIONS_RUNNER_DEBUG; a list in the file replaces it, and an empty one checks nothing. |

### `github.workflow.run`

The scripts the steps run.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the control on or off. On by default. |

#### `github.workflow.run.script_injection`

Detects workflow run scripts that inline user-controlled template expressions directly, letting attacker-controlled values break out and execute commands. It also reads the `script:` of actions/github-script, and follows the inputs of actions and reusable workflows to the values their callers send.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the check on or off. On by default. |

#### `github.workflow.run.env_injection`

Detects workflows that write user-controlled content to GITHUB_ENV or GITHUB_PATH, letting an attacker override variables or hijack later steps.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the check on or off. On by default. |

#### `github.workflow.run.unverified_scripts`

Detects pipeline jobs that execute a script without integrity verification, such as piping a remote download directly into a shell.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the check on or off. On by default. |
| `trusted_urls` | list of strings | List of URL patterns that should not trigger findings; supports wildcards. |

### `github.workflow.jobs`

Whether the security jobs can still fail the workflow.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the control on or off. On by default. |

#### `github.workflow.jobs.weakened_security_jobs`

Detects security jobs with `continue-on-error: true`, which hides a failed scan.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the check on or off. On by default. |
| `security_job_patterns` | list of strings | List of job name patterns considered security jobs; supports wildcards. |
| `allow_failure_must_be_false` | block with `enabled` | When enabled, reports the matched security jobs that have `continue-on-error: true`. |

### `github.workflow.runners`

The runners the jobs run on.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the control on or off. On by default. |

#### `github.workflow.runners.authorized_runners`

Verifies that the jobs in scope, by default the ones that read secrets, ask for an authorized runner. It is off in the built-in default, and needs at least one of `authorized_runners`, `forbidden_labels` and `forbid_github_or_gitlab_hosted_runners`.

On GitHub, a job asks for the labels of its `runs-on:`, and for its `group`. GitHub ignores the case of both, so the patterns do too. In a text such as `runs-on=${{ github.run_id }}/runner=2cpu`, where every part is `key=value`, each part is a label, and a pattern can also match the whole text. A label that holds an expression is `GH-WORKFLOW-RUNNERS-2` when its value decides the verdict. A pattern can hold an expression too: `runs-on=${{ github.run_id }}` matches that label as written, whatever the spaces inside `${{ }}`. When the labels or the group read `${{ matrix.KEY }}`, each combination of the matrix is judged on its own, up to 64. A nested key (`matrix.settings.host`) or a value that is a list is `GH-WORKFLOW-RUNNERS-2` when it decides the verdict. GitHub-hosted runners are the labels `ubuntu-*`, `windows-*` and `macos-*`: a job that also asks for another label, or for a group, isn't counted as hosted. A job that calls a reusable workflow is left out, and the jobs of that workflow are judged instead. The finding points at the first label, or at the group when there is no label.

A job has a capability because of what it uses or runs itself, or through the composite actions it calls: the actions, the permissions of its own `permissions:` block, the expressions it reads, the commands of its scripts and its images, those of `uses: docker://` included. A secret in the workflow's `env:` counts for every job. `secrets.GITHUB_TOKEN` and the workflow's `permissions:` don't count, since every job has them. The script files a job runs aren't read. A name in `applies_to.capabilities` that no capability declares is an error.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the check on or off. Off by default. |
| `applies_to.capabilities` | list of strings | The rule applies to the jobs that have one of these capabilities. The default is secrets_access. |
| `applies_to.all_jobs` | bool | The rule applies to every job. It can't be set together with capabilities. |
| `authorized_runners` | list of objects | The runners a job may ask for. A job passes when it matches one entry: every pattern of `labels`, and the runner `group` when it is set (GitHub only). |
| `forbidden_labels` | list of strings | Patterns of labels no job may ask for, even when an authorized runner matches. |
| `forbid_github_or_gitlab_hosted_runners` | bool | When true, flags a job that a runner operated by GitHub or GitLab.com could pick up. |

### `github.workflow.uses`

The actions and reusable workflows the workflows use: where they come from, their versions, and the ones that must be there.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the control on or off. On by default. |

#### `github.workflow.uses.colliding_refs`

Flags external CI references pinned to a name that exists upstream as both a tag and a branch, since the ambiguity can silently switch which revision runs.

It covers the actions and the reusable workflows, and says when the two names point at different commits. It asks GitHub,
so it doesn't run offline.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the check on or off. On by default. |

#### `github.workflow.uses.required_actions`

Verifies that every action or reusable workflow declared as required in the configuration is actually referenced by the project's workflows.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the check on or off. Off by default. |
| `required` | string | Human-readable boolean expression defining required actions or reusable workflows; each entry is an owner/repo[/path] name, without `@` and a version, since any version counts. Mutually exclusive with required_groups. |
| `required_groups` | list of lists of strings | Required actions or reusable workflows in DNF form: outer array is OR, inner array is AND. Each is named as in `required`. Mutually exclusive with required. |

#### `github.workflow.uses.pinned_by_sha`

Requires third-party GitHub Actions to be pinned to a full commit SHA instead of a mutable tag or branch reference.

The tag of an immutable release counts as pinned, unless a branch has the same name. So does an action that
`.github/workflows/actions.lock` locks for every workflow that reaches it; a lockfile doesn't cover reusable workflows.
The repository's own actions and workflows are exempt. Offline and on GitHub Enterprise
Server, releases aren't read, so the tag of an immutable release is flagged.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the check on or off. On by default. |
| `trusted_owners` | list of strings | Owners (`acme`) and repositories (`acme/tools`) exempt from the pin-by-SHA requirement, matched case-insensitively. A repository covers its root action and the ones in its folders. Only owners already inside the workflow's trust boundary should be listed. |

#### `github.workflow.uses.archived`

Flags actions hosted in a GitHub repository that has been archived, since it no longer receives maintenance or security fixes.

It covers the actions and the reusable workflows, and doesn't run offline.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the check on or off. On by default. |

#### `github.workflow.uses.known_cves`

Verifies that the pinned version of every third-party action is free of published security advisories in the GitHub Advisory Database.

The version is the one of the tag. A moving tag, such as `v4`, is flagged only when an advisory affects everything it can
point at. A commit SHA takes the version of the release tag that points at it. A warning names a commit with no such tag,
when its action has advisories, and a branch isn't compared. A pre-release, or a tag with a suffix such as `v3-node20`, is
compared only with an advisory about a pre-release of the same version. Withdrawn advisories don't count. The check doesn't run offline,
and finds nothing on GitHub Enterprise Server, where Plumber doesn't read advisories.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the check on or off. On by default. |

#### `github.workflow.uses.missing_refs`

Verifies that a pinned action commit SHA actually exists in the action's upstream repository.

It covers the actions and the reusable workflows, and doesn't run offline. An import whose commit is missing can't be
read either, so the run also lists it and exits 3.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the check on or off. On by default. |

#### `github.workflow.uses.lockfile_missing_refs`

Verifies that `.github/workflows/actions.lock` lists every remote action used by each workflow it covers, since a missing one stops the run or fails the step.

A repository with no lockfile has no finding. The check doesn't run on a lockfile that can't be read or has a version
other than v0.0.2 and v0.0.3, and the run exits 3.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the check on or off. On by default. |

#### `github.workflow.uses.authorized_sources`

Verifies that third-party GitHub Actions referenced in workflows come from an authorized owner, org allowlist, or minimum-popularity source.

Stars never authorize a reusable workflow. Offline, they aren't read, so `minimum_stars` authorizes nothing.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the check on or off. On by default. |
| `trust_github_official_actions` | bool | Trusts first-party GitHub-owned actions (actions/*, github/*). |
| `trust_same_org_actions` | bool | Trusts actions whose owner is the same org or user as the scanned repository. |
| `minimum_stars` | int | When greater than 0, trusts any action whose upstream repository has at least this many GitHub stars; 0 disables the star check. |
| `trusted_github_actions` | list of strings | Lists action sources that are always allowed; each entry is an exact owner/repo or an owner/* wildcard, matched case-insensitively. |

#### `github.workflow.uses.mutable_remote_code`

Detects third-party actions whose own source fetches and executes code from a mutable ref without verifying it against a checksum, including obfuscated fetch-then-execute patterns.

The source of an action is its `action.yml`, its `main` file, `action.js`, `index.js`, `dist/index.js` and `src/index.js`,
or, for a container action, its `Dockerfile` or its image. The action at the root of the analyzed repository is checked
too. The actions of `actions` and `github` aren't read. A file that can't be read, or is over 16 MiB, gives a `GH-WORKFLOW-USES-10`
when nothing worse is found, and the run exits 3. Offline, only the repository's own action is checked.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the check on or off. On by default. |

### `github.workflow.secrets`

How the workflows handle secrets and credentials.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the control on or off. On by default. |

#### `github.workflow.secrets.inherited_secrets`

Detects reusable workflow calls made with secrets: inherit, which forwards every secret visible to the caller regardless of what the reusable workflow needs.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the check on or off. On by default. |

#### `github.workflow.secrets.persisted_credentials`

Detects checkout steps that persist credentials in .git/config, especially when a later step uploads that path into an artifact.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the check on or off. On by default. |

#### `github.workflow.secrets.exported_context`

Flags workflow steps that serialize the entire secrets context with toJSON(secrets), exposing every secret the job can access.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the check on or off. On by default. |

### `github.workflow.triggers`

What the events that start the workflows let untrusted code do.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the control on or off. On by default. |

#### `github.workflow.triggers.untrusted_cache_writes`

Flags jobs granted cache write (cache-mode: write or write-only) on an event GitHub restricts to read-only cache access, such as pull_request_target, issue_comment or workflow_run: code in such a run can poison the caches default-branch runs restore.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the check on or off. On by default. |
| `exempt_workflows` | list of strings | List of glob patterns matched against the workflow file name, such as triage.yml; the check skips every job of a matching workflow. A workflow imported from another repository is named with its ref, such as build.yml@v1. |
| `exempt_jobs` | list of strings | List of glob patterns matched against the namespaced job name (<workflow>/<job>), such as triage/label; the check skips a matching job. A job of an imported workflow is named with the ref, such as build.yml@v1/label. |

#### `github.workflow.triggers.dangerous_triggers`

Detects workflows reachable via a trigger that runs with base-repository secrets while being influenceable by an unprivileged caller, combined with checking out fork-controlled code.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the check on or off. On by default. |

#### `github.workflow.triggers.untrusted_checkout`

Detects pull_request_target workflows that explicitly check out the pull request head, combining access to base-repo secrets with PR-author-controlled code.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the check on or off. On by default. |

#### `github.workflow.triggers.untrusted_artifacts`

Detects workflow_run jobs that download the files of a pull request's run and then run them, with the repository's secrets and token.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the check on or off. On by default. |

### `github.workflow.permissions`

The permissions the workflows give their token.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the control on or off. On by default. |

#### `github.workflow.permissions.missing_permissions`

Verifies that workflows declare an explicit permissions block instead of falling back to the repository's default GITHUB_TOKEN permissions.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the check on or off. On by default. |

#### `github.workflow.permissions.write_all_permissions`

Detects workflow permissions blocks that grant write-all, giving the GITHUB_TOKEN write access to every API scope.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the check on or off. On by default. |

### `github.workflow.syntax`

Whether GitHub can read the workflows.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the control on or off. On by default. |

#### `github.workflow.syntax.invalid_workflows`

Verifies that every workflow file under .github/workflows can be parsed as YAML; GitHub shows a file it cannot read as invalid and does not run it, so that workflow silently does nothing. GitHub's own schema checks, such as a job without runs-on, are out of scope.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the check on or off. On by default. |

## `github.repository`

Its control reads the API, so it doesn't run offline.

### `github.repository.protection`

The protection of branches and tags in the repository settings.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the control on or off. On by default. |

#### `github.repository.protection.branches`

Verifies that the default branch and the branches matching `name_patterns`, when they exist, are protected (`GH-REPOSITORY-PROTECTION-1`), and
that what branch protection rules and rulesets enforce together meets the settings below (`GH-REPOSITORY-PROTECTION-2`, its reasons in the
message). A setting is met when either of the two enforces it. For each wildcard pattern, a run reads the branches whose
name has the text before the wildcard, up to 1,000.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the check on or off. On by default. |
| `name_patterns` | list of strings | List of branch name patterns that must be protected; supports wildcards. |
| `default_must_be_protected` | bool | When true, also requires the project's default branch to be protected, in addition to the name_patterns list. |
| `allow_force_push` | bool | When false, force push must be disabled on protected branches. |
| `code_owner_approval_required` | bool | When true, code owner approval is required. |

#### `github.repository.protection.tags`

Verifies that the tags in use are protected (`GH-REPOSITORY-PROTECTION-3`) by active rulesets, the organization's included: tag updates and
deletions blocked, and tag creation restricted. For each wildcard pattern, a run reads the 1,000 most recent tags with the
text before the wildcard in their name.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the check on or off. On by default. |
| `name_patterns` | list of strings | List of tag name patterns that must be protected; supports wildcards. Empty or unset (the default): rules on all tags (a GitHub ruleset on ~ALL, a GitLab protected tag `*`) with no exclusion must protect every tag. Otherwise each pattern is checked on its own, once an existing tag matches it or a workflow triggers on it. Workflow tag triggers never add a pattern. |
| `require_creation_restricted` | bool | When true, tag creation must also be restricted, on top of tag updates and deletions being blocked. |

## `gitlab`

The GitLab controls, in two groups: `ci` for what the CI configuration says, and `project` for the settings of the
project. A group has no `enabled` key.

## `gitlab.ci`

| Key | Type | Description |
|---|---|---|
| `file` | string | The CI file an `--offline` run reads, such as `ci/main.yml`. With none, it reads `.gitlab-ci.yml`. The flag is --ci-file, and it wins over the key. A remote run ignores the key and reads the CI file the project names. |

### `gitlab.ci.image`

Where the jobs' images come from and how they are referenced.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the control on or off. On by default. |

#### `gitlab.ci.image.authorized_sources`

Verifies that container images referenced in the pipeline are pulled only from an authorized registry.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the check on or off. On by default. |
| `trusted_urls` | list of strings | List of trusted registry URLs or patterns; supports wildcards. A pattern without a registry, such as `myorg/*`, is on Docker Hub. |
| `trust_docker_hub_official_images` | bool | Trusts official Docker Hub images, such as `nginx` or `docker.io/library/nginx`. |

#### `gitlab.ci.image.forbidden_tags`

Flags container images referenced by mutable or forbidden tags (such as latest) and, when configured, requires images to be pinned by digest.

A finding here can start an attack path, which also needs the CI/CD variables of the project settings. Without the
Maintainer role, the check runs and shows no path.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the check on or off. On by default. |
| `tags` | list of strings | List of forbidden tags, such as latest or dev. |
| `must_be_pinned_by_digest` | bool | When true, all images must use immutable digest references, taking precedence over the forbidden tags list. |
| `exempt_images` | list of strings | Images exempt from both the forbidden-tag and the digest checks while they use one of the forbidden tags, matched on registry/name without tag or digest (glob patterns as in trusted_urls). |

### `gitlab.ci.services`

The services the jobs start.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the control on or off. On by default. |

#### `gitlab.ci.services.docker_in_docker`

Flags CI/CD jobs that use a Docker-in-Docker service, or that configure it with an insecure, TLS-disabled daemon. On GitLab, a job's services include the ones of the `default:` keyword it inherits.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the check on or off. On by default. |
| `detect_insecure_daemon` | bool | When true, also flags insecure daemon configuration in jobs that use a Docker-in-Docker service. |

### `gitlab.ci.cache`

The caches the jobs restore.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the control on or off. On by default. |

#### `gitlab.ci.cache.unprotected_caches`

Flags the jobs that restore a cache with `unprotect: true`. GitLab then gives the job the cache of the unprotected
branches, which a merge request can write. A job that only saves its cache (`policy: push`) isn't flagged.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the check on or off. On by default. |

### `gitlab.ci.script`

The commands the jobs run.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the control on or off. On by default. |

#### `gitlab.ci.script.unsafe_variable_expansion`

Detects CI variables expanded in a shell re-interpretation context such as eval or sh -c, where an attacker-controlled value could execute as code.

A finding here can start an attack path, which also needs the CI/CD variables of the project settings. Without the
Maintainer role, the check runs and shows no path.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the check on or off. On by default. |
| `dangerous_variables` | list of strings | List of CI/CD variable names whose values come from user input and should not appear in script blocks susceptible to shell injection. |
| `allowed_patterns` | list of strings | List of regex patterns. A script line that matches one of them is left out, and the other lines of its block are still checked. |

#### `gitlab.ci.script.unverified_scripts`

Detects pipeline jobs that execute a script without integrity verification, such as piping a remote download directly into a shell.

A finding here can start an attack path, which also needs the CI/CD variables of the project settings. Without the
Maintainer role, the check runs and shows no path.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the check on or off. On by default. |
| `trusted_urls` | list of strings | List of URL patterns that should not trigger findings; supports wildcards. |

### `gitlab.ci.variables`

The variables the CI configuration sets.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the control on or off. On by default. |

#### `gitlab.ci.variables.debug_trace`

Detects pipelines that enable CI debug tracing, which prints masked variable values into job logs.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the check on or off. On by default. |
| `forbidden_variables` | list of strings | CI/CD variable names that must not be set to true. The default is CI_DEBUG_TRACE and CI_DEBUG_SERVICES; a list in the file replaces it, and an empty one checks nothing. |

#### `gitlab.ci.variables.overridden_variables`

Detects pipeline configuration that redefines a CI/CD variable that should only be set in CI/CD Settings. It reads the project's own CI files: the CI file and its `include:local` files. A value that any other include sets isn't flagged.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the check on or off. On by default. |
| `variables` | list of strings | List of CI/CD variable names that must not be defined in the pipeline file; they should only be set via GitLab CI/CD Settings > Variables. |

### `gitlab.ci.jobs`

Where the jobs are defined, and whether the security jobs can still fail the pipeline.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the control on or off. On by default. |

#### `gitlab.ci.jobs.hardcoded_jobs`

Flags pipeline jobs defined directly in the CI configuration instead of sourced from an approved CI/CD component or include. On GitLab, a job in a file included with `include:local` is defined in the CI configuration, and a job in a file of the same project included with `project:` or `component:` is not. A job that redefines or extends a job of an included template, component or file comes from that include. Hidden jobs (`.name`) are left out.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the check on or off. Off by default. |

#### `gitlab.ci.jobs.weakened_security_jobs`

Detects security jobs weakened by allow_failure, a rules override, or when: manual, any of which can let a critical scan be skipped. On GitLab, a rule with `when: never` or `when: manual` counts when the project wrote the job, or redefined the `rules:` of an included one; the rules of an included job left as they are don't.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the check on or off. On by default. |
| `security_job_patterns` | list of strings | List of job name patterns considered security jobs; supports wildcards. |
| `allow_failure_must_be_false` | block with `enabled` | Toggle requiring allow_failure to be false on matched security jobs. |
| `rules_must_not_be_redefined` | block with `enabled` | Toggle requiring rules to not be redefined on matched security jobs. |
| `when_must_not_be_manual` | block with `enabled` | Toggle requiring when to not be set to manual on matched security jobs. |

### `gitlab.ci.runners`

The runners the jobs run on.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the control on or off. On by default. |

#### `gitlab.ci.runners.authorized_runners`

Verifies that the jobs in scope, by default the ones that read secrets, ask for an authorized runner. It is off in the built-in default, and needs at least one of `authorized_runners`, `forbidden_labels` and `forbid_github_or_gitlab_hosted_runners`.

On GitLab, a job asks for the runner its `tags:` name, or the `default:` tags it inherits. A trigger job runs on no runner and is left out. A job is also left out when the run can't read all its tags, for example when they come from an include it couldn't read. A tag that holds a variable, such as `$POOL`, is `GL-CI-RUNNERS-2` when its value decides the verdict. A pattern can hold a variable too: `${RUNNER_TAG}` matches the tag `${RUNNER_TAG}` as written. When the job's `parallel:matrix` gives that variable its values, each combination is judged on its own, up to 64. GitLab.com hosted runners are the tags `saas-*` and every untagged job, and count only for a project on gitlab.com: an offline run without `CI_SERVER_FQDN` doesn't know the host, so it leaves them out and says so. The finding points at the job's first tag, or at the job when it has none. A name in `applies_to.capabilities` that no capability declares, or a `group` on GitLab, is an error.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the check on or off. Off by default. |
| `applies_to.capabilities` | list of strings | The rule applies to the jobs that have one of these capabilities. The default is secrets_access. |
| `applies_to.all_jobs` | bool | The rule applies to every job. It can't be set together with capabilities. |
| `authorized_runners` | list of objects | The runners a job may ask for. A job passes when it matches one entry: every pattern of `labels`, and the runner `group` when it is set (GitHub only). |
| `forbidden_labels` | list of strings | Patterns of labels no job may ask for, even when an authorized runner matches. |
| `forbid_github_or_gitlab_hosted_runners` | bool | When true, flags a job that a runner operated by GitHub or GitLab.com could pick up. |

### `gitlab.ci.include`

What the pipeline includes: where the templates and components come from, their versions, and the ones it must have.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the control on or off. On by default. |

#### `gitlab.ci.include.colliding_refs`

Flags external CI references pinned to a name that exists upstream as both a tag and a branch, since the ambiguity can silently switch which revision runs. On GitLab, it checks the `ref` of each `include:project` and the version of each component on the same GitLab instance, unless it's a full commit SHA, `latest`, `HEAD` or `~latest`. It needs one request per project and ref, and a second one when a branch has that name. It doesn't run with `--offline`.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the check on or off. On by default. |

#### `gitlab.ci.include.outdated`

Verifies that included CI/CD components and templates use the latest available version. A component's latest version is the newest of the last 50 versions in the CI/CD catalog that still has the component, and a component that isn't in the catalog has none. A file of another project pinned with a `ref` like `templates/go@1.2.0` has as latest the newest tag starting with `templates/go@`. Other includes have no latest version. A pre-release is the latest only when every version is one. A version newer than the latest, a ref that isn't a version number, a forbidden version, and a partial version such as `1` or `1.2` that the latest one starts with aren't flagged. The check reads GitLab, so it doesn't run offline.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the check on or off. On by default. |

#### `gitlab.ci.include.forbidden_versions`

Flags included CI/CD components and templates that use a version forbidden by the configuration, such as a mutable branch reference. The patterns are globs, where `*` matches any text and `{main,master}` matches either name. The default branch is the project's. An offline run without `CI_DEFAULT_BRANCH` doesn't know it, so only the patterns count, and it says so.

A finding here can start an attack path, which also needs the CI/CD variables of the project settings. Without the
Maintainer role, the check runs and shows no path.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the check on or off. On by default. |
| `forbidden_versions` | list of strings | List of version patterns considered forbidden, such as latest, main, or HEAD. |
| `default_branch_is_forbidden_version` | bool | Adds the project's default branch to the forbidden versions list; set false to allow includes pinned to it. |

#### `gitlab.ci.include.pinned`

Flags an include that its owner can change after you reviewed it. A remote file needs `integrity`, the SHA256 hash of its content, unless its URL names a full commit (`GL-CI-INCLUDE-9`). A component, or a file of another project, needs a full commit SHA: a tag, a branch, a short SHA or a partial version can move (`GL-CI-INCLUDE-10`). The project's own files and GitLab's templates (`include: template`) are left out. So is a version that `forbidden_versions` reports, and one that a variable names. The check doesn't see that a tag is protected, because that is a setting of the other project.

A finding here can start an attack path, which also needs the CI/CD variables of the project settings. Without the
Maintainer role, the check runs and shows no path.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the check on or off. On by default. |
| `trusted_sources` | list of strings | Sources that don't need to be pinned, as globs on the host and the path, such as `gitlab.com/acme/*`. Defaults to GitLab's own components. |
| `trust_same_group` | bool | Leaves out the projects of the same top-level group on the same GitLab instance. An offline run without `CI_SERVER_FQDN` and `CI_PROJECT_PATH` doesn't know the group, and says so. |

#### `gitlab.ci.include.required_templates`

Verifies that every CI/CD template required by the configuration is included in the pipeline and that its job keys are not overridden. A template is named by its path, with or without `.yml` or `.yaml`, such as `Jobs/SAST.gitlab-ci`. A file of another project is named by its path, or by the part before `@` of a `ref` like `templates/go/go@0.1.0`. Local and remote includes count as templates. A job counts as overridden when the project's own files redefine one of its keys, and the finding is on that job. A hidden job, such as `.base`, counts too, when the template itself defines it. The project's own files are the CI file and its `include:local` files: a file or a component of the same project, included with `project:` or `component:`, isn't one. Plumber refuses a `required` that doesn't parse, or that is set together with `required_groups`.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the check on or off. Off by default. |
| `required` | string | Human-readable boolean expression defining required templates; supports AND, OR, and parentheses, with AND binding tighter than OR. Mutually exclusive with required_groups. |
| `required_groups` | list of lists of strings | Required templates in DNF form: outer array is OR, inner array is AND. Mutually exclusive with required. |

#### `gitlab.ci.include.required_components`

Verifies that every CI/CD component required by the configuration is included in the pipeline and that its job keys are not overridden. A component is named by its path without the host or the version, such as `components/sast/sast`. A job counts as overridden when the project's own files redefine one of its keys, and the finding is on that job. A hidden job, such as `.base`, counts too, when the component itself defines it. The project's own files are the CI file and its `include:local` files: a file or a component of the same project, included with `project:` or `component:`, isn't one. Plumber refuses a `required` that doesn't parse, or that is set together with `required_groups`.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the check on or off. Off by default. |
| `required` | string | Human-readable boolean expression defining required components; supports AND, OR, and parentheses, with AND binding tighter than OR. Mutually exclusive with required_groups. |
| `required_groups` | list of lists of strings | Required components in DNF form: outer array is OR, inner array is AND. Mutually exclusive with required. |

#### `gitlab.ci.include.authorized_components`

Verifies that every CI/CD component the pipeline includes comes from a trusted source: an allowlisted pattern, the project's own root namespace, the same GitLab instance, or GitLab's official namespaces. In a source or a pattern, `$CI_SERVER_FQDN`, `$CI_SERVER_HOST`, `$CI_SERVER_URL`, `$CI_PROJECT_PATH`, `$CI_PROJECT_NAMESPACE` and `$CI_PROJECT_ROOT_NAMESPACE` read as the project's values. A source that still holds a variable, or has a `.` or `..` segment, is never trusted. An offline run without `CI_SERVER_FQDN` and `CI_PROJECT_PATH` doesn't know the project, so only the patterns and the official namespaces count, and it says so.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the check on or off. On by default. |
| `trusted_components` | list of strings | Lists component sources that are always allowed; each entry is matched against the resolved component source and supports wildcards. |
| `trust_same_group_components` | bool | Trusts components hosted under the scanned project's root namespace on the same GitLab instance. |
| `trust_same_instance_components` | bool | Trusts any component hosted on the same GitLab instance as the scanned project; always off on gitlab.com. |
| `trust_gitlab_official_components` | bool | Trusts GitLab's own curated component namespaces on gitlab.com (gitlab.com/components/*, gitlab.com/gitlab-org/*). |

### `gitlab.ci.run`

The CI/CD functions the jobs run.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the control on or off. On by default. |

#### `gitlab.ci.run.authorized_functions`

Verifies that every CI/CD function referenced by a job's `run:` steps comes from a trusted source: an allowlisted pattern or the project's own top-level group on the same GitLab instance. Local and `builtin://` functions are out of scope. A reference with a variable, or with a `.` or `..` segment, is never trusted.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the check on or off. On by default. |
| `trusted_functions` | list of strings | Lists function sources that are always allowed; each entry is matched as literal text against the func: reference and supports wildcards. |
| `trust_same_group_functions` | bool | Trusts function references under the project's top-level group, on the GitLab instance's host or its container registry. An offline run without `CI_SERVER_FQDN` and `CI_PROJECT_PATH` doesn't know the project, so it trusts no group. |

## `gitlab.project`

Its controls read the API, so none of them runs offline.

### `gitlab.project.protection`

The protection of branches and tags in the project settings.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the control on or off. On by default. |

#### `gitlab.project.protection.branches`

Verifies that the default branch and the branches matching `name_patterns`, when they exist, are protected (`GL-PROJECT-PROTECTION-1`), and
that the protection GitLab applies to each meets the settings below (`GL-PROJECT-PROTECTION-2`, its reasons in the message). When
several protected-branch rules match a branch, GitLab applies the most permissive mix: force push if one rule allows
it, the lowest push and merge levels, and code owner approval if one rule requires it. That mix is what the check
judges. A rule name is a GitLab wildcard, so its `*` also matches `/`. When the token can't read the branches or their
rules, the check doesn't run.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the check on or off. On by default. |
| `name_patterns` | list of strings | List of branch name patterns that must be protected; supports wildcards. |
| `default_must_be_protected` | bool | When true, also requires the project's default branch to be protected, in addition to the name_patterns list. |
| `allow_force_push` | bool | When false, force push must be disabled on protected branches. |
| `code_owner_approval_required` | bool | When true, code owner approval is required. |
| `min_merge_access_level` | int | Minimum access level required to merge (0 = No one, 30 = Developer, 40 = Maintainer). With 0, any level other than No one is flagged. |
| `min_push_access_level` | int | Minimum access level required to push (0 = No one, 30 = Developer, 40 = Maintainer). With 0, any level other than No one is flagged. |

#### `gitlab.project.protection.tags`

Verifies that the tags in use are protected (`GL-PROJECT-PROTECTION-3`): tag updates and deletions blocked, which every GitLab
protected tag does, and tag creation restricted to Maintainers. Tags are in use when the project has some, or when a
job runs on tags (`only: [tags]`, or a rule on `$CI_COMMIT_TAG` that isn't `when: never`). With `name_patterns`, the
check reads the 1000 most recently updated tags. When the token can't read the tags or their rules, or the project has
1000 protected tags or more, the check doesn't run.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the check on or off. On by default. |
| `name_patterns` | list of strings | List of tag name patterns that must be protected; supports wildcards. Empty or unset (the default): rules on all tags (a GitHub ruleset on ~ALL, a GitLab protected tag `*`) with no exclusion must protect every tag. Otherwise each pattern is checked on its own, once an existing tag matches it or a workflow triggers on it. Workflow tag triggers never add a pattern. |
| `require_creation_restricted` | bool | When true, tag creation must also be restricted, on top of tag updates and deletions being blocked. |

### `gitlab.project.merge_request`

The approval rules and the merge request settings of the project.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the control on or off. On by default. |

#### `gitlab.project.merge_request.minimum_approvals`

Verifies that a protected branch can't be merged with fewer approvals than the configured minimum (`GL-PROJECT-MERGE-REQUEST-1`). GitLab
requires every rule that applies, so the check looks at the rules covering all protected branches (those on all
protected branches, or on all branches) and passes when one of them requires enough approvals. When none does, each of
them below the minimum is a finding. A report rule such as `Coverage-Check`, or a code owner rule, only applies in some
merge requests, so it is never enough on its own. Approval rules need GitLab Premium.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the check on or off. Off by default. |
| `minimum_required_approvals` | int | Fewest approvals that the strictest rule covering all protected branches must require. 1 by default. |

#### `gitlab.project.merge_request.approval_settings`

Verifies that the project's merge request approval settings (author and committer approval, rule overrides,
re-authentication, approval reset on new commits) meet the configured policy (`GL-PROJECT-MERGE-REQUEST-2`). A key left out or `false`
isn't checked. Approval settings need GitLab Premium: on a Free project, GitLab reports the protections as off.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the check on or off. Off by default. |
| `prevent_approval_by_author` | bool | When true, expects that merge request authors cannot approve their own merge requests. |
| `prevent_approvals_by_committers` | bool | When true, expects that users who committed to a merge request cannot approve it. |
| `prevent_editing_approval_rules_in_mr` | bool | When true, expects that approval rules cannot be overridden per merge request. |
| `require_re_auth_to_approve` | bool | When true, expects that approving a merge request requires re-authentication. |
| `behavior_when_commit_is_added` | string | Least strict behavior accepted when a commit is added to an open merge request: `keep_approvals`, `remove_approvals_by_code_owners` or `remove_all_approvals`, from the least to the most strict. |

#### `gitlab.project.merge_request.approval_coverage`

Verifies that at least one merge request approval rule applies to all protected branches (`GL-PROJECT-MERGE-REQUEST-3`). A rule on all
branches counts. Rules that name branches one by one don't, even when together they cover every protected branch, and
neither do report and code owner rules, which only apply in some merge requests.
Approval rules need GitLab Premium: a Free project has none, so it raises this code.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the check on or off. Off by default. |

#### `gitlab.project.merge_request.merge_settings`

Verifies that the project's merge request and merge settings (merge method, squash policy, merge trains, source-branch
removal, the pipeline and thread merge gates) match the configured policy (`GL-PROJECT-MERGE-REQUEST-4`). When GitLab doesn't show these
settings to the token, the check doesn't run. Merged results pipelines and merge trains need GitLab Premium.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the check on or off. Off by default. |
| `merge_method` | string | Expected merge method: `merge`, `ff` or `rebase_merge`. Unset is not checked. |
| `squash_option` | string | Expected squash policy: `never`, `always`, `default_on` or `default_off`. Unset is not checked. |
| `merge_pipelines_enabled` | bool | Expected merged results pipelines setting. Unset is not checked. |
| `merge_trains_enabled` | bool | Expected merge trains setting. Unset is not checked. |
| `allow_merge_on_skipped_pipeline` | bool | Expected value of "allow merge when the pipeline is skipped". Unset is not checked. |
| `resolve_outdated_diff_discussions` | bool | Expected value of the setting that resolves outdated diff discussions. Unset is not checked. |
| `printing_merge_request_link_enabled` | bool | Expected value of the setting that prints the merge request link on push. Unset is not checked. |
| `remove_source_branch_after_merge` | bool | Expected default for deleting the source branch after merge. Unset is not checked. |
| `pipelines_must_succeed` | bool | Expected value of GitLab's "Pipelines must succeed" merge gate (only_allow_merge_if_pipeline_succeeds); unset means not checked. |
| `all_threads_must_be_resolved` | bool | Expected value of GitLab's "All threads must be resolved" merge gate (only_allow_merge_if_all_discussions_are_resolved); unset means not checked. |

### `gitlab.project.members`

The members of the project.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the control on or off. On by default. |

#### `gitlab.project.members.quota`

Verifies that the number of project members with the Owner, Maintainer and Developer roles, and the total number of
members, stay within the configured bounds, which are inclusive (`GL-PROJECT-MEMBERS-1`). Members inherited from a group count, each
person once, at their highest role. Access-token bots, blocked or banned users and memberships waiting for approval
don't count. When the token can't list the members, or there are over 2000 of them, the check doesn't run.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the check on or off. Off by default. |
| `owner_min` | int | Fewest members with the Owner role the project must have. Unset asserts nothing. |
| `owner_max` | int | Most members with the Owner role the project may have. Unset asserts nothing. |
| `maintainer_min` | int | Fewest members with the Maintainer role the project must have. Unset asserts nothing. |
| `maintainer_max` | int | Most members with the Maintainer role the project may have. Unset asserts nothing. |
| `developer_min` | int | Fewest members with the Developer role the project must have. Unset asserts nothing. |
| `developer_max` | int | Most members with the Developer role the project may have. Unset asserts nothing. |
| `total_min` | int | Fewest members at any role the project must have, access-token bots excluded. Unset asserts nothing. |
| `total_max` | int | Most members at any role the project may have, access-token bots excluded. Unset asserts nothing. |

### `gitlab.project.security_policy`

The security policy project linked to the project.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the control on or off. On by default. |

#### `gitlab.project.security_policy.source`

Verifies that the project links the expected GitLab security policy project (`GL-PROJECT-SECURITY-POLICY-1`). With no expected project, any
linked one passes. A link inherited from a group isn't seen. GitLab gives the same empty answer when nothing is linked
and when the token can't read the policy project, so below the Developer role an empty answer means that the check
doesn't run. Security policies need GitLab Ultimate.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the check on or off. Off by default. |
| `expected_project_id` | int | Numeric GitLab project ID the linked security policy project must match; unset requires only that some policy project is linked. |
| `expected_project_path` | string | Full namespace/project path the linked security policy project must match, compared case-insensitively; ignored when expected_project_id is also set. |

### `gitlab.project.variables`

The CI/CD variables set in the project settings, read with the Maintainer role. With a lower role, or offline, its
checks don't run. The checks judge the project's own variables, not those of its groups, and never read a value.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the control on or off. On by default. |

#### `gitlab.project.variables.protected`

Verifies that CI/CD settings variables are marked protected so they are not exposed to pipelines running on unprotected
branches. The GitLab attack paths need this check. When the token can't list the variables, the check is "not run" and
the run exits with 3.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the check on or off. On by default. |

#### `gitlab.project.variables.masked`

Verifies that CI/CD settings variables are masked so their values do not print in job logs. File variables are left
out.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the check on or off. Off by default. |

### `gitlab.project.cache`

The cache settings of the project, read with the Maintainer role. With a lower role, or offline, its check doesn't run.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the control on or off. On by default. |

#### `gitlab.project.cache.separate_caches`

Verifies that "Use separate caches for protected branches" is on in Settings > CI/CD > General pipelines. When the token
can't read the setting, the check is "not run" and the run exits with 3.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the check on or off. On by default. |

## `mise`

The mise-en-place controls, on both providers. The block is off by default, and a file that has one must say `enabled`.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns every mise control on or off. Off by default. |
| `exempt_packages` | list of strings | Tool keys exempted from every mise check, globs allowed (such as `aqua:my-org/*`). |
| `exempt_paths` | list of strings | Repository paths whose mise files are not checked, globs with `/` as separator (such as `examples/**`). |

### `mise.config`

The mise configs of the repository: having one, and committing no local config.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the control on or off. On by default. |

#### `mise.config.required`

The repository has a mise config. A `.tool-versions` file alone doesn't count: it is asdf's file. Raises `MISE-CONFIG-1`.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the check on or off. Off by default. |

#### `mise.config.local_files`

No mise local config, such as `mise.local.toml`, is committed. Raises `MISE-CONFIG-2`.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the check on or off. On by default. |

### `mise.lockfile`

The mise lockfiles, which pin what every tool request installs.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the control on or off. On by default. |

#### `mise.lockfile.committed`

Every config that declares tools has a committed lockfile, and none turns lockfiles off. Raises `MISE-LOCKFILE-1` and `MISE-LOCKFILE-2`.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the check on or off. On by default. |

#### `mise.lockfile.locked_tools`

Every tool request has an entry in the lockfile, and no tool is only in `.tool-versions`. Raises `MISE-LOCKFILE-3` and `MISE-LOCKFILE-4`.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the check on or off. On by default. |

#### `mise.lockfile.checksums`

Every locked download has a checksum. Raises `MISE-LOCKFILE-5` and `MISE-LOCKFILE-6`.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the check on or off. On by default. |

#### `mise.lockfile.provenance`

What a locked download says about who built it. Raises `MISE-LOCKFILE-7` and `MISE-LOCKFILE-8`.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the check on or off. On by default. |
| `required` | list of strings | Backends whose locked downloads must record a provenance, globs allowed (such as `aqua:*`). None by default. |
| `trusted` | list of strings | Provenance kinds a locked download may record. By default, the four that mise records: `slsa`, `github-attestations`, `cosign` and `minisign`. An empty list trusts none. |

#### `mise.lockfile.platforms`

Every tool that locks downloads has one for each required platform it is installed on. Raises `MISE-LOCKFILE-9`.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the check on or off. On by default. |
| `required` | list of strings | Platforms to lock (such as `linux-x64`). None by default, so the check finds nothing. |

#### `mise.lockfile.format`

No lockfile has a format older than the minimum. Raises `MISE-LOCKFILE-10`.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the check on or off. On by default. |
| `minimum_version` | int | Oldest `lockfile_version` accepted. 0 by default, so the check finds nothing. |

### `mise.versions`

The tool versions the mise configs ask for.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the control on or off. On by default. |

#### `mise.versions.forbidden_versions`

No tool request uses a forbidden version, or one that can't be read without running mise. Raises `MISE-VERSIONS-1` and `MISE-VERSIONS-2`.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the check on or off. On by default. |
| `versions` | list of strings | Version requests a tool must not use, globs allowed (such as `latest` or `lts/*`). |

### `mise.sources`

Where mise downloads the tools from.

`registries` and `options` leave out the tools that `tools` reports. When `tools` is off, they check every tool.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the control on or off. On by default. |

#### `mise.sources.tools`

Every tool is trusted. Raises `MISE-SOURCES-1`.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the check on or off. Off by default. |
| `trusted` | list of strings | Tools that may be installed, matched against the tool's full mise name and the backend its lock entry records, globs allowed. An empty list trusts none. |

#### `mise.sources.registries`

Every download URL in the lockfile is trusted. Raises `MISE-SOURCES-2`.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the check on or off. Off by default. |
| `trusted` | list of strings | Download URLs `mise.lock` may record, globs allowed. An empty list trusts none. |

#### `mise.sources.replacements`

Every `url_replacements` entry sends downloads to a trusted URL. Raises `MISE-SOURCES-3`.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the check on or off. Off by default. |
| `trusted` | list of strings | URLs a `url_replacements` entry may send downloads to, globs allowed. An empty list trusts none. |

#### `mise.sources.options`

Every tool option that changes the download location points at a trusted URL. Raises `MISE-SOURCES-4`.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the check on or off. Off by default. |
| `trusted` | list of strings | URLs a tool option (`api_url`, `endpoint`, `url`, `platforms.<p>.url`, package indexes) may point at, globs allowed. An empty list trusts none. |

### `mise.tasks`

The tasks the mise projects declare.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the control on or off. On by default. |

#### `mise.tasks.required_tasks`

Every mise project declares the required tasks. Raises `MISE-TASKS-1`.

| Key | Type | Description |
|---|---|---|
| `enabled` | bool | Turns the check on or off. Off by default. |
| `required` | list of strings | Tasks every mise project must declare, by name or alias, globs allowed (such as `lint:*`). |
