# Feature inventory

What v1 keeps, changes, adds and removes compared with the old CLI (v0). Each rewrite step applies the decisions
for its commands ([project-structure.md](project-structure.md#rewrite-order)). Anything not listed here is kept as
it is. v1 is a major release: what it removes goes with no warning release first, and the v1 migration guide and
`CHANGELOG.md` list it.

The Users columns name the [integrations](glossary.md#where-it-runs) that pass an option: the GitHub Action
(`action.yml`) and the GitLab component (`templates/plumber.yml`, through `PLUMBER_ANALYZE_*` variables).

## What changes for users

Built:

| Change | v0 |
|---|---|
| `analyze [target]` runs every analyzer of the repository's provider and merges their findings into one report: `github` and `mise` on GitHub, `gitlab` and `mise` on GitLab. Each finding names its analyzer | One provider per run, which checks mise as one of its controls |
| The target is a path, a URL or a git remote, and its host gives the provider: github.com, `*.ghe.com`, gitlab.com, or a host with `github` or `gitlab` in its name. Otherwise `--provider` or a `.plumber.yaml` with one provider's block says it | `--provider`, `--project`, `--gitlab-url` and `--github-url` |
| Without a target, `analyze` reads the `origin` remote and the `HEAD` commit of the clone in the working directory, and reads that commit from the provider. A remote run reads its files through a sparse clone, so it needs the `git` binary | A local run reads the files on disk |
| `analyze --offline` runs each analyzer whose files are in the working directory, uncommitted edits included, with no token and no request, and exits 0 or 1. On GitLab it reads `.gitlab-ci.yml`, or the file `--ci-file` names, and its `include:local` files, and warns once when other includes aren't read | With no token, a run in a clone reads the files on disk on both providers, and exits 3 |
| The ref can be a branch, a tag or a commit, and a ref that doesn't exist fails before the fetch | `--branch`, a branch only |
| A missing GitHub token, an unreadable repository or an unknown ref fails at the start, with exit 2, and a bad `--min-score` exits 2 before any request | The run goes on |
| Controls are topics with named checks (12 on GitHub, 15 on GitLab, 5 for mise), and `--controls`, the report and the errors name the topic. `--controls gitlab.ci.image` runs one control, and `--controls gitlab.ci` or `--controls mise` every control of the group. Controls have no `CTRL-` id | 27 controls on GitLab and 28 on GitHub, each with a `CTRL-` id |
| An unknown name in `--controls` is an error that lists every control, before any request, and so is a control that no analyzer of the run has | Accepted when the other provider has the control |
| The token comes from the environment only: `GITHUB_TOKEN` or `GH_TOKEN` on every GitHub host, and `GITLAB_TOKEN` on every GitLab host. Without one, a public repository of github.com or GitLab is still analyzed | Falls back to `gh auth token` |
| The letter of the Plumber Score says who can attack the pipeline, and the severity of a finding depends on the attack path it is on ([ADR 0024](decisions/0024-the-score-comes-from-the-attack-paths.md)). `explain` shows no severity | A score that adds up the findings, with a fixed severity for each code |
| Findings are in a stable order. `analyze` prints a text report that shows each attack path with the line to fix, and `--findings` prints every finding with its fix instead. `-o report.json` also writes the JSON report, and `-o -` prints it alone. The text report gives findings and paths their OWASP, CWE and MITRE ATT&CK labels, and warns when a check that is off may hide a path | A text report with tables, `--print` |
| An error prints one line, and Ctrl-C stops the requests under way: `analyze` then prints no report and exits 2 | Prints the command's usage |
| `plumber` alone prints the help, and `version` prints one line, or JSON with `--json`, or the version with `--short` | |
| `--log-level` on every command sets the log level: `debug`, `info` (default), `warn` or `error`. Another value is an error | `--verbose` |
| Colors on a terminal and in the logs of GitHub and GitLab CI. `--no-color` on every command and `NO_COLOR` turn them off, on stdout and in the log lines | Log lines always in color, `--no-color` on some `config` subcommands |
| `.plumber.yaml` has snake_case keys and an `analyze:` section, and an unknown key is an error | Unknown keys are ignored |
| The `mise` section must say `enabled`. Its 5 checks become 14, in 5 controls, each with its own `enabled` | A section that doesn't say is on. One check covers the whole lockfile |
| The `mise` checks run the same way offline and on both providers. A mise file that can't be read is listed, the other findings stay, and the run exits 3 | An unreadable mise file stops the run |

Planned:

| Change | Step |
|---|---|
| A run reads every import the token can read, and the settings when an enabled check needs them; an import or a check the token can't read for says "not run", and the run ends with exit 3 and a list on stderr | 10, 11 |
| `plumber doctor` checks the setup and the rights of the token, check by check (monorepo#1053) | after v1 ships |
| The checks of zizmor and poutine | 15 |

## Commands

Kept as they are: `completion`, `help`, and `config` with `generate`, `init` and `validate`.
`config generate` builds its file from `config.Default()`, and `--providers` keeps only the `github`, `gitlab` or
`mise` sections it names.

| Command | Decision | Why |
|---|---|---|
| `capabilities`, `capabilities defaults` | remove | No command prints the built-in list. It stays in `internal/config/capabilities.yaml`. |
| `catalog` | remove | Nobody runs it: the platform imports the Go package, and the docs site keeps its own lists. `explain` and `config generate` cover what it says. |
| `explain` | change | It takes a control, such as `explain gitlab.ci.image`, and prints what the control checks, the rights it needs from the token and every issue code it can raise, in full. It takes a check too, such as `explain gitlab.ci.image.forbidden_tags`, and a group, such as `explain gitlab.ci`, whose controls it lists. `--list` lists the controls. An issue code gets an error that names its control, an `ISSUE-` code of the old CLI one that names its new codes, and an unknown name one that points to `--list`. `--all` and `--json` go. |
| `config view` | remove | It prints the whole configuration, hundreds of lines for a file that changes two keys. `config diff` shows what a file changes. |
| `config resolve` | remove | `config view` that writes to a file, for the same reason. |
| `config diff` | keep, fix | It ignores `extends`, so an overlay shows every missing key as removed. In v1 every file is an overlay, and `diff` lists only the keys whose value differs from the default. |
| `config generate --overlay` | remove | Every file is an overlay in v1, so a file with only `version: "3.0"` is already the starter. |
| `config slim` | remove | It turned a full file into an overlay. In v1 `config migrate` does that for a v0 file, and `config diff` lists what a file changes. |
| `config validate --fail-warnings` | remove | Loading has no warnings in v1: an unknown key, a v0 file, an invalid pattern or a required check that requires nothing is an error. |
| `config migrate` | keep, align flags | `-c/--config` replaces `--input`, and `-o <file> -f` replaces `--in-place`, as in the other subcommands. It prints to stdout unless `-o` names a file, `-f` overwrites an existing one, and a key with no v1 name is refused. |
| `analyze` | keep, run analyzers | One command runs the analyzers of the provider, or of the working directory with `--offline`, and merges their findings ([ADR 0017](decisions/0017-analyze-runs-analyzers.md)). |
| `score-compare` | remove | A hidden tool for Radar. It belongs in an internal tool. |
| `version` | keep, add `--json` and `--short` | `plumber --version` stays an unknown flag. |
| `-v`, `--verbose` (global) | replace with `--log-level` | `-v` stays unused. |

## `analyze` flags

An option is a flag, and some also have a key of the `analyze:` section
([Configuration](architecture.md#configuration)). The flag wins over the file, and an empty flag counts as unset.
No option has a variable ([ADR 0003](decisions/0003-tokens-come-from-the-environment.md)): every `PLUMBER_ANALYZE_*`
variable is ignored. A removed flag gives cobra's plain "unknown flag" error. Flags that aren't listed are kept as
they are.

| Input | Flag | Key | Users | Decision |
|---|---|---|---|---|
| Target | `analyze [target]` | | | `owner/repo` or `group/subgroup/project` on github.com or gitlab.com, or a URL or git remote on any host. Replaces `--project`, `--github-url` and `--gitlab-url`. The rules are in [analyze-flow.md](analyze-flow.md#inputs-configuration-and-preflight). |
| Provider | `--provider` | | | `github` or `gitlab`, when the host doesn't say it. A github.com, `*.ghe.com` or gitlab.com host wins, and a `--provider` that contradicts it is an error. `PLUMBER_ANALYZE_PROVIDER` is ignored. |
| Ref | `--ref` | | component | Branch, tag or commit SHA, resolved to a commit before the fetch. Empty is the default branch, or `HEAD` without a target. Replaces `--branch` and `PLUMBER_ANALYZE_BRANCH`. |
| Offline run | `--offline` | | | Reads the working directory, with no provider. It takes no target, no `--ref` and no `--provider`. The rules are in [analyze-flow.md](analyze-flow.md#analyzers). |
| GitLab CI file | `--ci-file` | `gitlab.ci.file` | | The CI file of an offline run. Without `--offline` the flag is a usage error and the key is ignored: a remote run reads the project's CI configuration path. Replaces `--ci-config-path`. |
| Controls | `--controls`, `--skip-controls` | | Action, component | Kept as flags, and an error when both are given. No key: the component's `PLUMBER_ANALYZE_CONTROLS` and `PLUMBER_ANALYZE_SKIP_CONTROLS` are ignored, so it passes flags at the switch. |
| Score gate | `--min-score` | `min_score` | Action, component | Points from 0 to 100 or a letter: `--min-score 80`, or `--min-score B`. The component's `PLUMBER_ANALYZE_MIN_SCORE` is ignored. |

Removed, with no flag, variable or key:

| Flag | Users | Why |
|---|---|---|
| `--sanity` | none: neither `action.yml` nor `templates/plumber.yml` has a `sanity` input today | A run reads the settings when an enabled check needs them, as v0 does, and a check it can't read for is "not run". |
| `--min-points`, `--threshold` | Action (`--min-points`, and `--threshold` when not 100), component (`PLUMBER_ANALYZE_MIN_POINTS`, `PLUMBER_ANALYZE_THRESHOLD`) | `--min-score` takes the points that `--min-points` took, and `--threshold` was deprecated since the gate moved there. Both integrations must stop passing these at the switch. |
| `--no-controls` | | It makes a run evaluate nothing, which nobody needs. |
| `--fail-warnings` | Action, component | The configuration has no warnings in v1. |
| `--score-profile` | | v1 scores with v4 only. |
| `--resolve-depth` (`PLUMBER_ANALYZE_RESOLVE_DEPTH`, `resolve_depth`) | Action, component (`max` was planned for both) | A run reads every import the token can read. One it can't read is "not run". |
| `--github-url`, `--gitlab-url`, `--project` | component, Action (`github-url`) | The host and path of the target replace them. The Action's `github-url` input becomes part of the target at the switch (#805). |
| `--branch` | component | `--ref` replaces it, and takes a tag or a commit too. |
| `--score` | component (documented as a no-op) | It does nothing. |
| `--debug` (`PLUMBER_ANALYZE_DEBUG`) | | `--log-level debug` says how many requests a run sent, and names the ones that failed or were throttled. |

These variables go too:

| Variable | Users | Why |
|---|---|---|
| `PLUMBER_METADATA_TOKEN` | Action (`metadata-token`) | A run has one token. The public actions of an organization that refuses it are read without it ([ADR 0022](decisions/0022-github-imports-are-read-level-by-level.md)). The Action's input goes at the switch. |
| `PLUMBER_DISABLE_GITHUB_API` | | `--offline` replaces it. |

The progress bar goes, since a run takes seconds. The message about a newer version, with `PLUMBER_NO_UPDATE_CHECK`, comes
back after `v1.0.0`. `--score-point` is decided with the outputs, and `PLUMBER_SCORE_SIGN` and `PLUMBER_SCORE_PAYLOAD_OUT`
with the score push.

Kept as they are:

| Flag | Users | Decision |
|---|---|---|
| `--glsast`, `--mr-comment`, `--badge` | component | Keep, and warn on GitHub, where they do nothing useful. |

The help loses its hand-written "Optional flags" list, which has drifted from the real flags, and keeps the examples
and exit codes.

### The GitLab component at the switch

The component sets `PLUMBER_ANALYZE_CONTROLS`, `_SKIP_CONTROLS`, `_PROJECT`, `_GITLAB_URL`, `_BRANCH`, `_FAIL_WARNINGS`,
`_MIN_POINTS`, `_MIN_SCORE`, `_CONFIG`, `_VERBOSE`, `_SCORE_POINT` and `_JUNIT`. v1 reads no `PLUMBER_*` variable, so
it ignores all of them. At the switch the component must stop setting them and run `analyze --provider gitlab` with the target and
flags, `-c` for the `config_file` input included. Otherwise its configuration file, controls filter, project, branch
and gate are dropped without an error.

## Output formats

Kept: the text report, CSV, OCSF 1.8.0, SARIF 2.1.0, JUnit, GitLab SAST 15.0.4, PBOM and its CycloneDX 1.5 form,
the run cache that `explain -a` reads, the MR comment, the badge, and the score and platform pushes.

The JSON report changes:

- It gets a schema version key, and the letter and points of the score in `plumberScore`.
- It loses the v0.2.x blocks, one per control, which replace the `findings` array outside platform mode. Before step
  13 removes them, search the Action, the component, the platform and Radar for a reader.

## `.plumber.yaml` keys

| Key | Decision | Why |
|---|---|---|
| `analyze` (new) | add | `min_score`, the option above that has a key. |
| `gitlab.ci.file` (new) | add | The CI file of an offline run, as `--ci-file`. |
| `extends` | remove | Every file overlays the built-in default ([ADR 0015](decisions/0015-every-file-overlays-the-default.md)). `config migrate` removes it. |
| `capabilities` | keep | Document it in the migration guide. Platform mode ignores it. |
| `includePlumberDefaults` | remove | A list in `.plumber.yaml` is the whole list ([ADR 0015](decisions/0015-every-file-overlays-the-default.md)). `config migrate` writes the built-in list and the file's together where v0 joined them. |
| `<provider>.auth.requireAuth` | remove | Parsed and never read. |
| top-level `controls` and `engine` | turn into an error | v0 converts the first and ignores the second, with a warning. `config migrate` handles both. |
| `releaseWorkflowsMustNotRestoreUntrustedCache`, `pipelineMustNotLeakSecretsInConfig` | remove with v1 | A renamed control and a removed one, which v0 warns about. |

### Key names in v1

Each v0 control becomes one check of a v1 control ([ADR 0013](decisions/0013-one-control-per-topic.md)), and
`config migrate` rewrites a v0 file.

| v0 | v1 |
|---|---|
| `version`, `extends` | `version: "3.0"`, no `extends` |
| `gitlab.controls.<name>`, `github.controls.<name>` | `gitlab.<group>.<control>.<check>`, `github.<group>.<control>.<check>` (table below) |
| `mise` | `mise`, with the checks below. `enabled` is required in the section. `config migrate` writes `enabled: true` there in a file without `extends` and `enabled: false` in one with it, as v0 read them. In a file without `extends`, v0 ran only the checks the file listed, so the others are turned off |
| `capabilities` | `capabilities` (its keys are already snake_case) |
| none (`analyze` is new) | `analyze`: `min_score` |

Every check keeps the `enabled` field of its v0 control, and every control has one of its own, on by
default. Other fields go from camelCase to snake_case (`trustedUrls` → `trusted_urls`), with one rename the
tracer made: `containerImagesMustBePinnedByDigest` → `must_be_pinned_by_digest`. `includePlumberDefaults` goes.
On GitHub, `rulesMustNotBeRedefined` and `whenMustNotBeManual` of `securityJobsMustNotBeWeakened` go too: a workflow
has neither `rules` nor `when`, so they never raised anything. `config migrate` drops both.
In a file with `extends`, where v0 added the built-in allowlist to the file's (the key's default), the migrated
list holds the built-in entries first, then the file's. A file without `extends` keeps its own list, which is the
one v0 used, and the lists and `trust_*` switches it leaves out are written empty and off, as v0 read them there.

A file at `version: "3.0"` that still has v0 keys, or with an empty `version`, is migrated like any v0 file.

The v1 check of each v0 control:

| v0 control | GitLab | GitHub |
|---|---|---|
| `containerImageMustNotUseForbiddenTags` | `gitlab.ci.image.forbidden_tags` | `github.workflow.container.forbidden_tags` |
| `containerImageMustComeFromAuthorizedSources` | `gitlab.ci.image.authorized_sources` | |
| `branchMustBeProtected` | `gitlab.project.protection.branches` | `github.repository.protection.branches` |
| `tagMustBeProtected` | `gitlab.project.protection.tags` | `github.repository.protection.tags` |
| `mergeRequestApprovalRulesMustRequireMinimumApprovals` | `gitlab.project.merge_request.minimum_approvals` | |
| `mergeRequestApprovalRulesMustCoverAllProtectedBranches` | `gitlab.project.merge_request.approval_coverage` | |
| `mergeRequestApprovalSettingsMustBeCompliant` | `gitlab.project.merge_request.approval_settings` | |
| `mergeRequestSettingsMustBeCompliant` | `gitlab.project.merge_request.merge_settings` | |
| `numberOfProjectMembersMustRespectQuota` | `gitlab.project.members.quota` | |
| `projectMustHaveSecurityPolicySource` | `gitlab.project.security_policy.source` | |
| `cicdVariablesMustBeProtected` | `gitlab.project.variables.protected` | On by default, since the GitLab attack paths need it. A migrated file that doesn't set it gets it too. |
| `cicdVariablesMustBeMasked` | `gitlab.project.variables.masked` | |
| `externalRefsMustNotCollide` | `gitlab.ci.include.colliding_refs` | `github.workflow.uses.colliding_refs` |
| `pipelineMustNotEnableDebugTrace` | `gitlab.ci.variables.debug_trace` | `github.workflow.env.debug_trace` |
| `pipelineMustNotExecuteUnverifiedScripts` | `gitlab.ci.script.unverified_scripts` | `github.workflow.run.unverified_scripts` |
| `pipelineMustNotUseDockerInDocker` | `gitlab.ci.services.docker_in_docker` | `github.workflow.services.docker_in_docker` |
| `securityJobsMustNotBeWeakened` | `gitlab.ci.jobs.weakened_security_jobs` | `github.workflow.jobs.weakened_security_jobs` |
| `jobsMustRunOnAuthorizedRunners` | `gitlab.ci.runners.authorized_runners` | `github.workflow.runners.authorized_runners` |
| `pipelineMustNotIncludeHardcodedJobs` | `gitlab.ci.jobs.hardcoded_jobs` | |
| `pipelineMustNotOverrideJobVariables` | `gitlab.ci.variables.overridden_variables` | |
| `pipelineMustNotUseUnsafeVariableExpansion` | `gitlab.ci.script.unsafe_variable_expansion` | `allowed_patterns` leaves out the lines that match. In v0, one matching line leaves out its whole block. |
| `pipelineMustIncludeComponent` | `gitlab.ci.include.required_components` | |
| `pipelineMustIncludeTemplate` | `gitlab.ci.include.required_templates` | |
| `includesMustBeUpToDate` | `gitlab.ci.include.outdated` | |
| `includesMustNotUseForbiddenVersions` | `gitlab.ci.include.forbidden_versions` | |
| `componentMustComeFromAuthorizedSources` | `gitlab.ci.include.authorized_components` | |
| `functionMustComeFromAuthorizedSources` | `gitlab.ci.run.authorized_functions` | |
| `actionsMustBePinnedByCommitSha` | | `github.workflow.uses.pinned_by_sha` |
| `githubActionMustComeFromAuthorizedSources` | | `github.workflow.uses.authorized_sources` |
| `actionsMustNotBeArchived` | | `github.workflow.uses.archived` |
| `actionRefsMustExistUpstream` | | `github.workflow.uses.missing_refs` |
| `workflowLockfileMustListReferences` | | `github.workflow.uses.lockfile_missing_refs` |
| `actionsMustNotCarryKnownCVEs` | | `github.workflow.uses.known_cves` |
| `actionsMustNotExecuteMutableRemoteCode` | | `github.workflow.uses.mutable_remote_code` |
| `checkoutMustNotPersistCredentials` | | `github.workflow.secrets.persisted_credentials` |
| `reusableWorkflowsMustNotInheritSecrets` | | `github.workflow.secrets.inherited_secrets` |
| `workflowMustNotExportEntireSecretsContext` | | `github.workflow.secrets.exported_context` |
| `workflowMustNotInjectUserInputInScripts` | | `github.workflow.run.script_injection` |
| `workflowMustNotWriteUntrustedContentToGitHubEnv` | | `github.workflow.run.env_injection` |
| `workflowMustNotUseDangerousTriggers` | | `github.workflow.triggers.dangerous_triggers` |
| `pullRequestTargetMustNotCheckoutHead` | | `github.workflow.triggers.untrusted_checkout` |
| `untrustedTriggersMustNotWriteCache` | | `github.workflow.triggers.untrusted_cache_writes` |
| `workflowsMustDeclarePermissions` | | `github.workflow.permissions.missing_permissions` |
| `workflowMustNotGrantPermissionsWriteAll` | | `github.workflow.permissions.write_all_permissions` |
| `workflowMustIncludeRequiredActions` | | `github.workflow.uses.required_actions` |
| `workflowsMustBeValid` | | `github.workflow.syntax.invalid_workflows` |

The keys of `mise`:

| v0 | v1 |
|---|---|
| `required` | `config.required.enabled` |
| `lockfile.enabled` | `lockfile.enabled`, and `config.local_files.enabled` when it is false |
| `lockfile.requireChecksums` | `lockfile.checksums.enabled` |
| `lockfile.requireProvenance` | `lockfile.provenance.required` |
| `lockfile.trustedProvenance` | `lockfile.provenance.trusted` |
| `lockfile.requiredPlatforms` | `lockfile.platforms.required` |
| `lockfile.minimumLockfileVersion` | `lockfile.format.minimum_version` |
| `versions.forbiddenVersions` | `versions.forbidden_versions.versions` |
| `sources.enabled` | `sources.enabled`, and `enabled` in `tools`, `replacements` and `options` |
| `sources.trustedTools` | `sources.tools.trusted` |
| `sources.trustedRegistries` | `sources.registries.trusted`. v0 checked the URLs only when it was set, so `registries` is then on |
| `sources.trustedReplacement` | `sources.replacements.trusted` |
| `sources.trustedOptions` | `sources.options.trusted` |
| `tasks.enabled` | `tasks.enabled` and `tasks.required_tasks.enabled` |
| `tasks.required` | `tasks.required_tasks.required` |
| `exemptPackages`, `exemptPaths` | `exempt_packages`, `exempt_paths` |

The 27 GitHub controls benched in `configuration/registry.go` have no v1 check
([monorepo#934](https://github.com/getplumber/monorepo/issues/934)).
