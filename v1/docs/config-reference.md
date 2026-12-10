# Configuration reference

The keys of `.plumber.yaml`, as the Go types of `pkg/config` read them. Change this page in the PR that
adds, removes or changes a key. The docs bundle ships it as it is
([project-structure.md](project-structure.md#documentation)).

Every key is snake_case. A file is read on top of the built-in default, so a key it leaves out keeps
its default value, and a list in the file replaces the default one. Every control and every mise check
also has an `enabled` key, which turns it on or off. `enabled` is the only key of a control listed
here without a table.

## Config

The top level of the file.

| Key | Type | Description |
|---|---|---|
| `version` | string | The version of the file's format. |
| `extends` | string | The configuration this one builds on. The only value is plumber:default. |
| `analyze` | Analyze | The options that decide what a run checks. |
| `github` | github.Github | The GitHub controls. |
| `gitlab` | gitlab.Gitlab | The GitLab controls. |
| `mise` | mise.Mise | The mise-en-place checks, on both providers. |
| `capabilities` | list of Capability | Declares the capabilities a run recognizes in the pipeline, on top of the built-in ones. |

## Analyze

The analyze options that say what to check or how strict to be. A flag wins over its PLUMBER_ANALYZE_* variable, which wins over the file.

| Key | Type | Description |
|---|---|---|
| `resolve_depth` | ResolveDepth | How many levels of remote includes, components, actions and reusable workflows a run fetches. |
| `sanity` | bool | Runs the checks of the project's settings. |
| `min_score` | MinScore | The lowest score letter that passes, overall or per stage. |
| `min_points` | float64 | The lowest score, from 0 to 100, that passes. When neither min_points nor min_score is set, a run needs 100. |
| `fail_warnings` | bool | Turns configuration warnings into errors. |
| `controls` | list of strings | When set, the only controls that run. |
| `skip_controls` | list of strings | Controls that don't run. |
| `score_profile` | string | The scoring formula: v4 or v3. |

## ResolveDepth

ResolveDepth is a number of levels, or every level. In the file it is a non-negative integer or "max".

## MinScore

MinScore is a score letter, A to E, for the whole score, or one letter per stage. In the file it is a letter or an object with static, depth and sanity keys.

| Key | Type | Description |
|---|---|---|
| `static` | string | The letter of the static stage. |
| `depth` | string | The letter of the depth stage. |
| `sanity` | string | The letter of the sanity stage. |

## Capability

Capability names a capability and the recognizers that find it in a pipeline.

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

The GitHub controls, grouped by topic. A control that isn't configured doesn't run.

### `github.container.image_must_not_use_forbidden_tags`

Flags container images referenced by mutable or forbidden tags (such as latest) and, when configured, requires images to be pinned by digest.

| Key | Type | Description |
|---|---|---|
| `tags` | list of strings | List of forbidden tags, such as latest or dev. |
| `must_be_pinned_by_digest` | bool | When true, all images must use immutable digest references, taking precedence over the forbidden tags list. |
| `exempt_images` | list of strings | Images exempt from both the forbidden-tag and the digest checks while they use one of the forbidden tags, matched on registry/name without tag or digest (glob patterns). |

### `github.protection.branch_must_be_protected`

Verifies that the analyzed branch is protected and that the protection settings are compliant: direct pushes and force pushes blocked, access levels tight enough, and code owner approval enforced where required.

| Key | Type | Description |
|---|---|---|
| `name_patterns` | list of strings | List of branch name patterns that must be protected; supports wildcards. |
| `default_must_be_protected` | bool | When true, also requires the project's default branch to be protected, in addition to the name_patterns list. |
| `allow_force_push` | bool | When false, force push must be disabled on protected branches. |
| `code_owner_approval_required` | bool | When true, code owner approval is required. |

### `github.protection.tag_must_be_protected`

Verifies that release tag patterns in use (configured ones and those workflows trigger on) are protected: tag updates and deletions blocked and tag creation restricted.

| Key | Type | Description |
|---|---|---|
| `name_patterns` | list of strings | List of tag name patterns that must be protected; supports wildcards. Empty or unset (the default): rules on all tags (a GitHub ruleset on ~ALL, a GitLab protected tag `*`) with no exclusion must protect every tag. Otherwise each pattern is checked on its own, once an existing tag matches it or a workflow triggers on it. Workflow tag triggers never add a pattern. |
| `require_creation_restricted` | bool | When true, tag creation must also be restricted, on top of tag updates and deletions being blocked. |

### `github.pipeline.external_refs_must_not_collide`

Flags external CI references pinned to a name that exists upstream as both a tag and a branch, since the ambiguity can silently switch which revision runs.

### `github.pipeline.must_not_enable_debug_trace`

Detects pipelines that enable CI debug tracing, which prints masked variable values into job logs.

| Key | Type | Description |
|---|---|---|
| `forbidden_variables` | list of strings | CI/CD variable names that must not be set to true. The default is ACTIONS_STEP_DEBUG and ACTIONS_RUNNER_DEBUG; a list in the file replaces it, and an empty one checks nothing. |

### `github.pipeline.must_not_execute_unverified_scripts`

Detects pipeline jobs that execute a script without integrity verification, such as piping a remote download directly into a shell.

| Key | Type | Description |
|---|---|---|
| `trusted_urls` | list of strings | List of URL patterns that should not trigger findings; supports wildcards. |

### `github.pipeline.must_not_use_docker_in_docker`

Flags CI/CD jobs that use a Docker-in-Docker service, or that configure it with an insecure, TLS-disabled daemon.

| Key | Type | Description |
|---|---|---|
| `detect_insecure_daemon` | bool | When true, also flags insecure daemon configuration in jobs that use a Docker-in-Docker service. |

### `github.pipeline.security_jobs_must_not_be_weakened`

Detects security jobs weakened by allow_failure, a rules override, or when: manual, any of which can let a critical scan be skipped.

| Key | Type | Description |
|---|---|---|
| `security_job_patterns` | list of strings | List of job name patterns considered security jobs; supports wildcards. |
| `allow_failure_must_be_false` | control.Toggle | Sub-control toggle requiring allow_failure to be false on matched security jobs. |
| `rules_must_not_be_redefined` | control.Toggle | Sub-control toggle requiring rules to not be redefined on matched security jobs. |
| `when_must_not_be_manual` | control.Toggle | Sub-control toggle requiring when to not be set to manual on matched security jobs. |

### `github.pipeline.jobs_must_run_on_authorized_runners`

Verifies that the jobs in scope, by default the ones that read secrets, ask for an authorized runner. It is off in the built-in default, and needs at least one of `authorized_runners`, `forbidden_labels` and `forbid_github_or_gitlab_hosted_runners`.

| Key | Type | Description |
|---|---|---|
| `applies_to.capabilities` | list of strings | The rule applies to the jobs that have one of these capabilities. The default is secrets_access. |
| `applies_to.all_jobs` | bool | The rule applies to every job. It can't be set together with capabilities. |
| `authorized_runners` | list of objects | The runners a job may ask for. A job passes when it matches one entry: every pattern of `labels`, and the runner `group` when it is set (GitHub only). |
| `forbidden_labels` | list of strings | Patterns of labels no job may ask for, even when an authorized runner matches. |
| `forbid_github_or_gitlab_hosted_runners` | bool | When true, flags a job that a runner operated by GitHub or GitLab.com could pick up. |

### `github.actions.must_be_pinned_by_commit_sha`

Requires third-party GitHub Actions to be pinned to a full commit SHA instead of a mutable tag or branch reference.

| Key | Type | Description |
|---|---|---|
| `trusted_owners` | list of strings | List of action-owner prefixes exempt from the pin-by-SHA requirement, the owner and repository matched case-insensitively; only owners already inside the workflow's trust boundary should be listed. |

### `github.actions.must_come_from_authorized_sources`

Verifies that third-party GitHub Actions referenced in workflows come from an authorized owner, org allowlist, or minimum-popularity source.

| Key | Type | Description |
|---|---|---|
| `trust_github_official_actions` | bool | Trusts first-party GitHub-owned actions (actions/*, github/*). |
| `trust_same_org_actions` | bool | Trusts actions whose owner is the same org or user as the scanned repository. |
| `minimum_stars` | int | When greater than 0, trusts any action whose upstream repository has at least this many GitHub stars; 0 disables the star check. |
| `trusted_github_actions` | list of strings | Lists action sources that are always allowed; each entry is an exact owner/repo or an owner/* wildcard, matched case-insensitively. |
| `include_plumber_defaults` | bool | In overlay mode, unions Plumber's curated default trusted list with trusted_github_actions; set false to trust only the listed entries; ignored in legacy mode. |

### `github.actions.must_not_be_archived`

Flags actions hosted in a GitHub repository that has been archived, since it no longer receives maintenance or security fixes.

### `github.actions.refs_must_exist_upstream`

Verifies that a pinned action commit SHA actually exists in the action's upstream repository.

### `github.actions.must_not_carry_known_cves`

Verifies that the pinned version of every third-party action is free of published security advisories in the GitHub Advisory Database.

### `github.actions.must_not_execute_mutable_remote_code`

Detects third-party actions whose own source fetches and executes code from a mutable ref without verifying it against a checksum, including obfuscated fetch-then-execute patterns.

### `github.secrets.checkout_must_not_persist_credentials`

Detects checkout steps that persist credentials in .git/config, especially when a later step uploads that path into an artifact.

### `github.secrets.reusable_workflows_must_not_inherit`

Detects reusable workflow calls made with secrets: inherit, which forwards every secret visible to the caller regardless of what the reusable workflow needs.

### `github.secrets.workflow_must_not_export_entire_context`

Flags workflow steps that serialize the entire secrets context with toJSON(secrets), exposing every secret the job can access.

### `github.workflow.must_not_inject_user_input_in_scripts`

Detects workflow run scripts that inline user-controlled template expressions directly, letting attacker-controlled values break out and execute commands.

### `github.workflow.must_not_write_untrusted_content_to_github_env`

Detects workflows that write user-controlled content to GITHUB_ENV or GITHUB_PATH, letting an attacker override variables or hijack later steps.

### `github.workflow.must_not_use_dangerous_triggers`

Detects workflows reachable via a trigger that runs with base-repository secrets while being influenceable by an unprivileged caller, combined with checking out fork-controlled code.

### `github.workflow.pull_request_target_must_not_checkout_head`

Detects pull_request_target workflows that explicitly check out the pull request head, combining access to base-repo secrets with PR-author-controlled code.

### `github.workflow.untrusted_triggers_must_not_write_cache`

Flags jobs granted cache write (cache-mode: write or write-only) on an event GitHub restricts to read-only cache access, such as pull_request_target, issue_comment or workflow_run: code in such a run can poison the caches default-branch runs restore. Exempted workflows and jobs are listed as accepted risk.

| Key | Type | Description |
|---|---|---|
| `exempt_workflows` | list of strings | List of glob patterns matched against the workflow file name, such as triage.yml; every job of a matching workflow is accepted risk: skipped by the check and listed in the output. |
| `exempt_jobs` | list of strings | List of glob patterns matched against the namespaced job name (<workflow>/<job>), such as triage/label; a matching job is accepted risk: skipped by the check and listed in the output. |

### `github.workflow.must_declare_permissions`

Verifies that workflows declare an explicit permissions block instead of falling back to the repository's default GITHUB_TOKEN permissions.

### `github.workflow.must_not_grant_permissions_write_all`

Detects workflow permissions blocks that grant write-all, giving the GITHUB_TOKEN write access to every API scope.

### `github.workflow.must_include_required_actions`

Verifies that every action or reusable workflow declared as required in the configuration is actually referenced by the project's workflows.

| Key | Type | Description |
|---|---|---|
| `required` | string | Human-readable boolean expression defining required actions or reusable workflows; each entry is an owner/repo[/path] prefix matched ref-agnostically. Mutually exclusive with required_groups. |
| `required_groups` | list of lists of strings | Required actions or reusable workflows in DNF form: outer array is OR, inner array is AND. Mutually exclusive with required. |

### `github.workflow.must_be_valid`

Verifies that every workflow file under .github/workflows can be parsed as YAML; GitHub shows a file it cannot read as invalid and does not run it, so that workflow silently does nothing. GitHub's own schema checks, such as a job without runs-on, are out of scope.

## `gitlab`

The GitLab controls, grouped by topic. A control that isn't configured doesn't run.

### `gitlab.container.image_must_not_use_forbidden_tags`

Flags container images referenced by mutable or forbidden tags (such as latest) and, when configured, requires images to be pinned by digest.

| Key | Type | Description |
|---|---|---|
| `tags` | list of strings | List of forbidden tags, such as latest or dev. |
| `must_be_pinned_by_digest` | bool | When true, all images must use immutable digest references, taking precedence over the forbidden tags list. |
| `exempt_images` | list of strings | Images exempt from both the forbidden-tag and the digest checks while they use one of the forbidden tags, matched on registry/name without tag or digest (glob patterns as in trusted_urls). |

### `gitlab.container.image_must_come_from_authorized_sources`

Verifies that container images referenced in the pipeline are pulled only from an authorized registry.

| Key | Type | Description |
|---|---|---|
| `trusted_urls` | list of strings | List of trusted registry URLs or patterns; supports wildcards. |
| `trust_docker_hub_official_images` | bool | Trusts official Docker Hub images, such as nginx or alpine. |
| `include_plumber_defaults` | bool | In overlay mode, unions Plumber's curated default trusted list with trusted_urls; set false to trust only the listed entries; ignored in legacy mode. |

### `gitlab.protection.branch_must_be_protected`

Verifies that the analyzed branch is protected and that the protection settings are compliant: direct pushes and force pushes blocked, access levels tight enough, and code owner approval enforced where required.

| Key | Type | Description |
|---|---|---|
| `name_patterns` | list of strings | List of branch name patterns that must be protected; supports wildcards. |
| `default_must_be_protected` | bool | When true, also requires the project's default branch to be protected, in addition to the name_patterns list. |
| `allow_force_push` | bool | When false, force push must be disabled on protected branches. |
| `code_owner_approval_required` | bool | When true, code owner approval is required. |
| `min_merge_access_level` | int | Minimum access level required to merge (0 = No one, 30 = Developer, 40 = Maintainer). |
| `min_push_access_level` | int | Minimum access level required to push (0 = No one, 30 = Developer, 40 = Maintainer). |

### `gitlab.protection.tag_must_be_protected`

Verifies that release tag patterns in use (configured ones and those workflows trigger on) are protected: tag updates and deletions blocked and tag creation restricted.

| Key | Type | Description |
|---|---|---|
| `name_patterns` | list of strings | List of tag name patterns that must be protected; supports wildcards. Empty or unset (the default): rules on all tags (a GitHub ruleset on ~ALL, a GitLab protected tag `*`) with no exclusion must protect every tag. Otherwise each pattern is checked on its own, once an existing tag matches it or a workflow triggers on it. Workflow tag triggers never add a pattern. |
| `require_creation_restricted` | bool | When true, tag creation must also be restricted, on top of tag updates and deletions being blocked. |

### `gitlab.merge_request.approval_rules_must_require_minimum_approvals`

Verifies that every merge request approval rule covering all protected branches requires at least the configured minimum number of approvals.

| Key | Type | Description |
|---|---|---|
| `minimum_required_approvals` | int | Fewest approvals a rule covering all protected branches must require; a covering rule below this is flagged. Unset asserts nothing. |

### `gitlab.merge_request.approval_rules_must_cover_all_protected_branches`

Verifies that at least one merge request approval rule applies to every protected branch, so none can be merged without a required approval.

### `gitlab.merge_request.approval_settings_must_be_compliant`

Verifies that the project's merge request approval settings (author and committer approval, rule overrides, re-authentication, approval reset on new commits) meet the configured policy.

| Key | Type | Description |
|---|---|---|
| `prevent_approval_by_author` | bool | When true, expects that merge request authors cannot approve their own merge requests. |
| `prevent_approvals_by_committers` | bool | When true, expects that users who committed to a merge request cannot approve it. |
| `prevent_editing_approval_rules_in_mr` | bool | When true, expects that approval rules cannot be overridden per merge request. |
| `require_re_auth_to_approve` | bool | When true, expects that approving a merge request requires re-authentication. |
| `behavior_when_commit_is_added` | string | Minimum required strictness for what happens to existing approvals when a commit is added to an open merge request; a project below the configured rung is flagged. |

### `gitlab.merge_request.settings_must_be_compliant`

Verifies that the project's merge request and merge settings (merge method, squash policy, merge trains, source-branch removal, the pipeline and thread merge gates) match the configured policy.

| Key | Type | Description |
|---|---|---|
| `merge_method` | string | Expected merge method. Unset is not checked. |
| `squash_option` | string | Expected squash policy. Unset is not checked. |
| `merge_pipelines_enabled` | bool | Expected merged results pipelines setting. Unset is not checked. |
| `merge_trains_enabled` | bool | Expected merge trains setting. Unset is not checked. |
| `allow_merge_on_skipped_pipeline` | bool | Expected value of "allow merge when the pipeline is skipped". Unset is not checked. |
| `resolve_outdated_diff_discussions` | bool | Expected value of the setting that resolves outdated diff discussions. Unset is not checked. |
| `printing_merge_request_link_enabled` | bool | Expected value of the setting that prints the merge request link on push. Unset is not checked. |
| `remove_source_branch_after_merge` | bool | Expected default for deleting the source branch after merge. Unset is not checked. |
| `pipelines_must_succeed` | bool | Expected value of GitLab's "Pipelines must succeed" merge gate (only_allow_merge_if_pipeline_succeeds); unset means not checked. |
| `all_threads_must_be_resolved` | bool | Expected value of GitLab's "All threads must be resolved" merge gate (only_allow_merge_if_all_discussions_are_resolved); unset means not checked. |

### `gitlab.project.members_must_respect_quota`

Verifies that the number of project members with the Owner, Maintainer and Developer roles, and the total number of members, stay within the configured bounds.

| Key | Type | Description |
|---|---|---|
| `owner_min` | int | Fewest members with the Owner role the project must have. Unset asserts nothing. |
| `owner_max` | int | Most members with the Owner role the project may have. Unset asserts nothing. |
| `maintainer_min` | int | Fewest members with the Maintainer role the project must have. Unset asserts nothing. |
| `maintainer_max` | int | Most members with the Maintainer role the project may have. Unset asserts nothing. |
| `developer_min` | int | Fewest members with the Developer role the project must have. Unset asserts nothing. |
| `developer_max` | int | Most members with the Developer role the project may have. Unset asserts nothing. |
| `total_min` | int | Fewest members at any role the project must have, access-token bots excluded. Unset asserts nothing. |
| `total_max` | int | Most members at any role the project may have, access-token bots excluded. Unset asserts nothing. |

### `gitlab.project.must_have_security_policy_source`

Verifies that the project directly links the expected GitLab security policy project.

| Key | Type | Description |
|---|---|---|
| `expected_project_id` | int | Numeric GitLab project ID the linked security policy project must match; unset requires only that some policy project is linked. |
| `expected_project_path` | string | Full namespace/project path the linked security policy project must match, compared case-insensitively; ignored when expected_project_id is also set. |

### `gitlab.variables.must_be_protected`

Verifies that CI/CD settings variables are marked protected so they are not exposed to pipelines running on unprotected branches.

### `gitlab.variables.must_be_masked`

Verifies that CI/CD settings variables are masked so their values do not print in job logs.

### `gitlab.pipeline.external_refs_must_not_collide`

Flags external CI references pinned to a name that exists upstream as both a tag and a branch, since the ambiguity can silently switch which revision runs.

### `gitlab.pipeline.must_not_enable_debug_trace`

Detects pipelines that enable CI debug tracing, which prints masked variable values into job logs.

| Key | Type | Description |
|---|---|---|
| `forbidden_variables` | list of strings | CI/CD variable names that must not be set to true. The default is CI_DEBUG_TRACE and CI_DEBUG_SERVICES; a list in the file replaces it, and an empty one checks nothing. |

### `gitlab.pipeline.must_not_execute_unverified_scripts`

Detects pipeline jobs that execute a script without integrity verification, such as piping a remote download directly into a shell.

| Key | Type | Description |
|---|---|---|
| `trusted_urls` | list of strings | List of URL patterns that should not trigger findings; supports wildcards. |

### `gitlab.pipeline.must_not_use_docker_in_docker`

Flags CI/CD jobs that use a Docker-in-Docker service, or that configure it with an insecure, TLS-disabled daemon.

| Key | Type | Description |
|---|---|---|
| `detect_insecure_daemon` | bool | When true, also flags insecure daemon configuration in jobs that use a Docker-in-Docker service. |

### `gitlab.pipeline.security_jobs_must_not_be_weakened`

Detects security jobs weakened by allow_failure, a rules override, or when: manual, any of which can let a critical scan be skipped.

| Key | Type | Description |
|---|---|---|
| `security_job_patterns` | list of strings | List of job name patterns considered security jobs; supports wildcards. |
| `allow_failure_must_be_false` | control.Toggle | Sub-control toggle requiring allow_failure to be false on matched security jobs. |
| `rules_must_not_be_redefined` | control.Toggle | Sub-control toggle requiring rules to not be redefined on matched security jobs. |
| `when_must_not_be_manual` | control.Toggle | Sub-control toggle requiring when to not be set to manual on matched security jobs. |

### `gitlab.pipeline.jobs_must_run_on_authorized_runners`

Verifies that the jobs in scope, by default the ones that read secrets, ask for an authorized runner. It is off in the built-in default, and needs at least one of `authorized_runners`, `forbidden_labels` and `forbid_github_or_gitlab_hosted_runners`.

| Key | Type | Description |
|---|---|---|
| `applies_to.capabilities` | list of strings | The rule applies to the jobs that have one of these capabilities. The default is secrets_access. |
| `applies_to.all_jobs` | bool | The rule applies to every job. It can't be set together with capabilities. |
| `authorized_runners` | list of objects | The runners a job may ask for. A job passes when it matches one entry: every pattern of `labels`, and the runner `group` when it is set (GitHub only). |
| `forbidden_labels` | list of strings | Patterns of labels no job may ask for, even when an authorized runner matches. |
| `forbid_github_or_gitlab_hosted_runners` | bool | When true, flags a job that a runner operated by GitHub or GitLab.com could pick up. |

### `gitlab.pipeline.must_not_include_hardcoded_jobs`

Flags pipeline jobs defined directly in the CI configuration instead of sourced from an approved CI/CD component or include.

### `gitlab.pipeline.must_not_override_job_variables`

Detects pipeline configuration that redefines a CI/CD variable that should only be set in CI/CD Settings.

| Key | Type | Description |
|---|---|---|
| `variables` | list of strings | List of CI/CD variable names that must not be defined in the pipeline file; they should only be set via GitLab CI/CD Settings > Variables. |

### `gitlab.pipeline.must_not_use_unsafe_variable_expansion`

Detects CI variables expanded in a shell re-interpretation context such as eval or sh -c, where an attacker-controlled value could execute as code.

| Key | Type | Description |
|---|---|---|
| `dangerous_variables` | list of strings | List of CI/CD variable names whose values come from user input and should not appear in script blocks susceptible to shell injection. |
| `allowed_patterns` | list of strings | List of regex patterns; script lines matching any of them are not flagged even if they contain a dangerous variable. |

### `gitlab.pipeline.must_include_component`

Verifies that every CI/CD component required by the configuration is included in the pipeline and that its job keys are not overridden.

| Key | Type | Description |
|---|---|---|
| `required` | string | Human-readable boolean expression defining required components; supports AND, OR, and parentheses, with AND binding tighter than OR. Mutually exclusive with required_groups. |
| `required_groups` | list of lists of strings | Required components in DNF form: outer array is OR, inner array is AND. Mutually exclusive with required. |

### `gitlab.pipeline.must_include_template`

Verifies that every CI/CD template required by the configuration is included in the pipeline and that its job keys are not overridden.

| Key | Type | Description |
|---|---|---|
| `required` | string | Human-readable boolean expression defining required templates; supports AND, OR, and parentheses, with AND binding tighter than OR. Mutually exclusive with required_groups. |
| `required_groups` | list of lists of strings | Required templates in DNF form: outer array is OR, inner array is AND. Mutually exclusive with required. |

### `gitlab.includes.must_be_up_to_date`

Verifies that included CI/CD components and templates use the latest available version.

### `gitlab.includes.must_not_use_forbidden_versions`

Flags included CI/CD components and templates that use a version forbidden by the configuration, such as a mutable branch reference.

| Key | Type | Description |
|---|---|---|
| `forbidden_versions` | list of strings | List of version patterns considered forbidden, such as latest, main, or HEAD. |
| `default_branch_is_forbidden_version` | bool | Adds the project's default branch to the forbidden versions list; set false to allow includes pinned to it. |

### `gitlab.components.must_come_from_authorized_sources`

Verifies that every CI/CD component the pipeline includes comes from a trusted source: an allowlisted pattern, the project's own root namespace, or the same GitLab instance.

| Key | Type | Description |
|---|---|---|
| `trusted_components` | list of strings | Lists component sources that are always allowed; each entry is matched against the resolved component source and supports wildcards. |
| `trust_same_group_components` | bool | Trusts components hosted under the scanned project's root namespace on the same GitLab instance. |
| `trust_same_instance_components` | bool | Trusts any component hosted on the same GitLab instance as the scanned project; always off on gitlab.com. |
| `trust_gitlab_official_components` | bool | Trusts GitLab's own curated component namespaces on gitlab.com (gitlab.com/components/*, gitlab.com/gitlab-org/*). |

### `gitlab.functions.must_come_from_authorized_sources`

Verifies that every CI/CD function referenced by a job's run: steps comes from a trusted source: an allowlisted pattern or the project's own root namespace on the same GitLab instance.

| Key | Type | Description |
|---|---|---|
| `trusted_functions` | list of strings | Lists function sources that are always allowed; each entry is matched as literal text against the func: reference and supports wildcards. |
| `trust_same_group_functions` | bool | Trusts function references hosted on the scanned GitLab instance under the project's root namespace. |

## `mise`

The mise-en-place checks, on both providers. Each check runs when the block and its own enabled key are on.

| Key | Type | Description |
|---|---|---|
| `required` | bool | Reports a repository with no mise config (ISSUE-1010). A .tool-versions file alone doesn't count: it is asdf's file. |
| `lockfile` | Lockfile | Checks that every mise config has a committed, up to date lockfile with checksums. |
| `versions` | Versions | Checks that no tool request uses a forbidden version. |
| `sources` | Sources | Checks where tools are fetched from: their backend, the settings that redirect fetching, and the tool options that change the download location. |
| `tasks` | Tasks | Checks that every mise project declares the required tasks. |
| `exempt_packages` | list of strings | Tool keys exempted from every mise check, globs allowed (such as aqua:my-org/*). |
| `exempt_paths` | list of strings | Repository paths whose mise files are not checked, globs with / as separator (such as examples/**). |

### `mise.lockfile`

Every mise config has a committed, up to date lockfile with checksums.

| Key | Type | Description |
|---|---|---|
| `require_checksums` | bool | Reports a locked download that has no checksum. |
| `require_provenance` | list of strings | Backends (globs allowed, such as aqua:*) whose locked downloads must record a provenance (ISSUE-1006). |
| `trusted_provenance` | list of strings | Provenance kinds a locked download may record (ISSUE-1005). Absent means the built-in list; an empty list trusts no kind. |
| `required_platforms` | list of strings | Platforms (such as linux-x64) every tool that locks downloads must lock. |
| `minimum_lockfile_version` | int | Oldest accepted lockfile_version. |

### `mise.versions`

No tool request uses a forbidden version.

| Key | Type | Description |
|---|---|---|
| `forbidden_versions` | list of strings | Version requests a tool must not use, globs allowed (such as latest or lts/*). |

### `mise.sources`

Where tools are fetched from, through their backend, the settings that redirect fetching, and the tool options that change the download location.

| Key | Type | Description |
|---|---|---|
| `trusted_tools` | list of strings | Tools that may be installed, matched against the tool's full mise name, globs allowed (ISSUE-1013). |
| `trusted_registries` | list of strings | Download URLs mise.lock may record, globs allowed (ISSUE-1014). Absent leaves the URLs unchecked; an empty list trusts none. |
| `trusted_replacement` | list of strings | URLs a url_replacements entry may send downloads to, globs allowed (ISSUE-1015). Empty trusts none. |
| `trusted_options` | list of strings | URLs a tool option (api_url, url, platforms.<p>.url, pip indexes) may point at, globs allowed (ISSUE-1016). Empty trusts none. |

### `mise.tasks`

Every mise project declares the required tasks.

| Key | Type | Description |
|---|---|---|
| `required` | list of strings | Tasks every mise project must declare, by name or alias, globs allowed (such as lint:*). |
