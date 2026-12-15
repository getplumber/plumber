# Feature inventory

What v1 keeps, changes, adds and removes compared with the old CLI (v0). Each rewrite step applies the decisions
for its commands ([project-structure.md](project-structure.md#rewrite-order)). Anything not listed here is kept as
it is. v1 is a major release: what it removes goes with no warning release first, and the v1 migration guide and
`CHANGELOG.md` list it.

"Users" are the integrations that pass a flag: the GitHub Action (`action.yml`) and the GitLab component
(`templates/plumber.yml`, through `PLUMBER_ANALYZE_*` variables).

## What changes for users

Built:

| Change | v0 |
|---|---|
| `analyze github.com/owner/repo` or `analyze gitlab.com/group/project`: the host names the provider | `--provider`, `--project` and `--gitlab-url` |
| Controls are topics with named checks (6 on GitHub, 9 on GitLab), and `--controls`, the report and the errors name the topic | 27 controls on each |
| An unknown name in `--controls` is an error that lists the provider's controls, before any request | Accepted when the other provider has the control |
| The token comes from the environment only: `GITHUB_TOKEN` or `GH_TOKEN`, and `GITLAB_TOKEN` | Falls back to `gh auth token` |
| A run reads only the repository's own files | Fetches every import, and the settings a control needs |
| Findings are in a stable order, and the JSON report goes to stdout without `-o` | |
| An error prints one line, and Ctrl-C stops the requests under way | Prints the command's usage |
| `plumber` alone prints the help, and `version` prints one line, or JSON with `--json`, or the version with `--short` | |
| `PLUMBER_LOG_LEVEL` sets the log level: `debug`, `info` (default), `warn` or `error` | `--verbose` |
| Colors only on a terminal, and `--no-color` on every command turns them off, on stdout and in the log lines | Log lines always in color, `--no-color` on some `config` subcommands |

Planned:

| Change | Step |
|---|---|
| `.plumber.yaml` has snake_case keys and an `analyze:` section, and an unknown key is an error | 7 |
| The `mise` section and each of its checks must say `enabled`; a v0 file without `extends` reads a missing one as on | 7 |
| `--resolve-depth` and `--sanity` read imports and settings; a check whose stage is off says "not run" | 9, 11, 12 |
| A missing token or right fails at the start, with exit 2; v0 goes on and reports the settings as unknown | 9 |
| The ref can be a branch, a tag or a commit, and a local run needs no `git` binary | 9 |
| Three scores, Static, Depth and Sanity, each with its gate | 9, 13 |
| The checks of zizmor and poutine | 18 |

## Commands

Kept as they are: `analyze`, `completion`, `help`, and `config` with `generate`, `init` and `validate`.
`config generate` builds its file from `config.Default()`, and `--providers` keeps only the `github`, `gitlab` or
`mise` sections it names.

| Command | Decision | Why |
|---|---|---|
| `capabilities`, `capabilities defaults` | remove | No command prints the built-in list. It stays in `pkg/config/capabilities.yaml`. |
| `catalog` | remove | Nobody runs it: the platform imports the Go package, and the docs site keeps its own lists. `explain` and `config generate` cover what it says. |
| `explain` | change | It takes a control, such as `explain container`, and prints what the control checks and every ISSUE code it can raise, in full. `--list` lists the controls. |
| `config view` | remove | It prints the whole configuration, hundreds of lines for a file that changes two keys. `config diff` shows what a file changes. |
| `config resolve` | remove | `config view` that writes to a file, for the same reason. |
| `config diff` | keep, fix | It ignores `extends`, so an overlay shows every missing key as removed. In v1 every file is an overlay, and `diff` lists only the keys whose value differs from the default. |
| `config generate --overlay` | remove | Every file is an overlay in v1, so a file with only `version: "3.0"` is already the starter. |
| `config slim` | remove | It turned a full file into an overlay. In v1 `config migrate` does that for a v0 file, and `config diff` lists what a file changes. |
| `config validate --fail-warnings` | remove | Loading has no warnings in v1: an unknown key or a v0 file is an error. |
| `config migrate` | keep, align flags | `-c/--config` replaces `--input`, and `-o` is new, as in the other subcommands. It prints to stdout unless `-o` names a file, `-f` overwrites an existing one, and a key with no v1 name is refused. |
| `score-compare` | remove | A hidden tool for Radar. It belongs in an internal tool. |
| `version` | keep, add `--json` and `--short` | `plumber --version` stays an unknown flag. |
| `-v`, `--verbose` (global) | replace with `PLUMBER_LOG_LEVEL` | `-v` stays unused. |

## `analyze` flags

Every flag also reads `PLUMBER_ANALYZE_<FLAG>`, which the component relies on. The flags with a key below are also
read from the `analyze:` section ([Configuration](project-structure.md#configuration)). Flags that aren't listed are
kept as they are.

| Flag | Users | Decision |
|---|---|---|
| `--resolve-depth N\|max` (new) | Action, component (default `max`) | Default 0, key `resolve_depth`. Fetches imported actions, reusable workflows, includes and components. On GitLab it is 0 or `max`. |
| `--sanity` (new) | Action, component (default on) | Default off, key `sanity`. Reads protections, rulesets, project settings and, on GitHub, environments, workflow states and default token permissions. |
| `--min-points`, `--min-score` | Action, component | Keep, keys `min_points` and `min_score`. Add a gate per stage: `--min-score static=A,depth=C,sanity=A`. |
| `--controls`, `--skip-controls` | Action, component | Keep, keys `controls` and `skip_controls`. |
| `--fail-warnings` | Action, component | Keep, key `fail_warnings`. |
| `--score-profile` | | Keep, key `score_profile`. Drop `v3` once Radar no longer compares the two. |
| `--glsast`, `--mr-comment`, `--badge`, `--ci-config-path` | component | Keep, and warn on GitHub, where they do nothing useful. |
| `--threshold` | Action and component pass it when not 100 | Remove: deprecated since the gate moved to the score. The Action and the component stop passing it first. |
| `--score` | component (documented as a no-op) | Remove: it does nothing. |

The help loses its hand-written "Optional flags" list, which has drifted from the real flags, and keeps the examples
and exit codes.

## Output formats

Kept: the text report, CSV, OCSF 1.8.0, SARIF 2.1.0, JUnit, GitLab SAST 15.0.4, PBOM and its CycloneDX 1.5 form,
the run cache that `explain -a` reads, the MR comment, the badge, and the score and platform pushes.

The JSON report changes:

- It gets a schema version key, and the three scores next to the overall one, which stays in `plumberScore`.
- It loses the v0.2.x blocks, one per control, which replace the `findings` array outside platform mode. Before step
  13 removes them, search the Action, the component, the platform and Radar for a reader.

## `.plumber.yaml` keys

| Key | Decision | Why |
|---|---|---|
| `analyze` (new) | add | See the flags above. |
| `extends` | remove | Every file overlays the built-in default ([ADR 0015](adr/0015-every-file-overlays-the-default.md)). `config migrate` removes it. |
| `capabilities` | keep | Document it in the migration guide. Platform mode ignores it. |
| `include_plumber_defaults` | keep | Only on the two checks with an allowlist of sources. |
| `<provider>.auth.requireAuth` | remove | Parsed and never read. |
| top-level `controls` and `engine` | turn into an error | v0 converts the first and ignores the second, with a warning. `config migrate` handles both. |
| `releaseWorkflowsMustNotRestoreUntrustedCache`, `pipelineMustNotLeakSecretsInConfig` | remove with v1 | A renamed control and a removed one, which v0 warns about. |

### Key names in v1

Each v0 control becomes one check of a v1 control ([ADR 0013](adr/0013-one-control-per-topic.md)), and
`config migrate` rewrites a v0 file.

| v0 | v1 |
|---|---|
| `version`, `extends` | `version: "3.0"`, no `extends` |
| `gitlab.controls.<name>`, `github.controls.<name>` | `gitlab.<control>.<check>`, `github.<control>.<check>` (table below) |
| `mise` | `mise`, fields in snake_case (`lockfile.require_checksums`, `exempt_packages`, …). `enabled` is required in the section and in each check. `config migrate` writes `enabled: true` in each check that has none. The section gets `enabled: true` in a file without `extends` and `enabled: false` in one with it, as v0 read them. In a file without `extends`, v0 ran only the checks the file listed, so the others get `enabled: false` |
| `capabilities` | `capabilities` (its keys are already snake_case) |
| none (`analyze` is new) | `analyze`: `resolve_depth`, `sanity`, `min_score`, `min_points`, `fail_warnings`, `controls`, `skip_controls`, `score_profile` |

Every check keeps the `enabled` field of its v0 control, and every control has one of its own, on by
default. Other fields go from camelCase to snake_case (`trustedUrls` → `trusted_urls`,
`includePlumberDefaults` → `include_plumber_defaults`), with one rename the tracer made:
`containerImagesMustBePinnedByDigest` → `must_be_pinned_by_digest`. A file without `extends` gets
`include_plumber_defaults: false` on its allowlists, because v0 used that file's list alone. The lists and
the `trust_*` switches it leaves out are written empty and off, which is how v0 read them there.

A file at `version: "3.0"` that still has v0 keys, or with an empty `version`, is migrated like any v0 file.

Controls (G: GitLab, H: GitHub):

| v0 control | v1 check | On |
|---|---|---|
| `containerImageMustNotUseForbiddenTags` | `container.forbidden_tags` | G H |
| `containerImageMustComeFromAuthorizedSources` | `container.authorized_sources` | G |
| `branchMustBeProtected` | `protection.branches` | G H |
| `tagMustBeProtected` | `protection.tags` | G H |
| `mergeRequestApprovalRulesMustRequireMinimumApprovals` | `merge_request.minimum_approvals` | G |
| `mergeRequestApprovalRulesMustCoverAllProtectedBranches` | `merge_request.approval_coverage` | G |
| `mergeRequestApprovalSettingsMustBeCompliant` | `merge_request.approval_settings` | G |
| `mergeRequestSettingsMustBeCompliant` | `merge_request.merge_settings` | G |
| `numberOfProjectMembersMustRespectQuota` | `project.member_quota` | G |
| `projectMustHaveSecurityPolicySource` | `project.security_policy_source` | G |
| `cicdVariablesMustBeProtected` | `variables.protected` | G |
| `cicdVariablesMustBeMasked` | `variables.masked` | G |
| `externalRefsMustNotCollide` | `pipeline.colliding_refs` | G H |
| `pipelineMustNotEnableDebugTrace` | `pipeline.debug_trace` | G H |
| `pipelineMustNotExecuteUnverifiedScripts` | `pipeline.unverified_scripts` | G H |
| `pipelineMustNotUseDockerInDocker` | `pipeline.docker_in_docker` | G H |
| `securityJobsMustNotBeWeakened` | `pipeline.weakened_security_jobs` | G H |
| `jobsMustRunOnAuthorizedRunners` | `pipeline.authorized_runners` | G H |
| `pipelineMustNotIncludeHardcodedJobs` | `pipeline.hardcoded_jobs` | G |
| `pipelineMustNotOverrideJobVariables` | `pipeline.overridden_variables` | G |
| `pipelineMustNotUseUnsafeVariableExpansion` | `pipeline.unsafe_variable_expansion` | G |
| `pipelineMustIncludeComponent` | `pipeline.required_components` | G |
| `pipelineMustIncludeTemplate` | `pipeline.required_templates` | G |
| `includesMustBeUpToDate` | `includes.outdated` | G |
| `includesMustNotUseForbiddenVersions` | `includes.forbidden_versions` | G |
| `componentMustComeFromAuthorizedSources` | `components.authorized_sources` | G |
| `functionMustComeFromAuthorizedSources` | `functions.authorized_sources` | G |
| `actionsMustBePinnedByCommitSha` | `actions.pinned_by_sha` | H |
| `githubActionMustComeFromAuthorizedSources` | `actions.authorized_sources` | H |
| `actionsMustNotBeArchived` | `actions.archived` | H |
| `actionRefsMustExistUpstream` | `actions.missing_refs` | H |
| `actionsMustNotCarryKnownCVEs` | `actions.known_cves` | H |
| `actionsMustNotExecuteMutableRemoteCode` | `actions.mutable_remote_code` | H |
| `checkoutMustNotPersistCredentials` | `secrets.persisted_credentials` | H |
| `reusableWorkflowsMustNotInheritSecrets` | `secrets.inherited_secrets` | H |
| `workflowMustNotExportEntireSecretsContext` | `secrets.exported_context` | H |
| `workflowMustNotInjectUserInputInScripts` | `workflow.script_injection` | H |
| `workflowMustNotWriteUntrustedContentToGitHubEnv` | `workflow.env_injection` | H |
| `workflowMustNotUseDangerousTriggers` | `workflow.dangerous_triggers` | H |
| `pullRequestTargetMustNotCheckoutHead` | `workflow.untrusted_checkout` | H |
| `untrustedTriggersMustNotWriteCache` | `workflow.untrusted_cache_writes` | H |
| `workflowsMustDeclarePermissions` | `workflow.missing_permissions` | H |
| `workflowMustNotGrantPermissionsWriteAll` | `workflow.write_all_permissions` | H |
| `workflowMustIncludeRequiredActions` | `workflow.required_actions` | H |
| `workflowsMustBeValid` | `workflow.invalid_workflows` | H |

The 27 GitHub controls benched in `configuration/registry.go` have no v1 check
([monorepo#934](https://github.com/getplumber/monorepo/issues/934)).

## Removals in v1

The rows of `test/v0` keep the old behavior until the switch, which deletes them.

| Item | Replacement |
|---|---|
| `analyze --threshold` | `--min-score` or `--min-points` |
| `analyze --score` | none: the banner is on by default |
| `score-compare` | an internal tool for Radar |
| `capabilities`, `capabilities defaults` | none: the built-in list is in `pkg/config/capabilities.yaml` |
| `catalog` | `explain <control>` for the ISSUE codes, `config generate` for the controls and checks |
| `explain ISSUE-…`, `explain --all`, `explain --json` | `explain <control>`. An ISSUE code gets an error that names its control, and an unknown name one that points to `--list`. |
| `CTRL-` ids | the name of the control (`container`) or the path of the check (`container.forbidden_tags`) |
| `config view`, `config resolve` | `config diff` for what a file changes |
| `config generate --overlay` | none: a file with only `version: "3.0"` is the starter |
| `config slim` | `config migrate` for a v0 file, `config diff` for what a file changes |
| `config migrate --input` | `-c/--config` |
| `config migrate --in-place` | `-o <file> -f` |
| `config validate --fail-warnings` | none: loading has only errors |
| `extends: plumber:default` | none: every file overlays the built-in default |
| a file without `extends`, read as the whole configuration | none: `config migrate` keeps every key, and the file overlays the default |
| `auth.requireAuth` | none: it never did anything |
| top-level `controls` and `engine` | `config migrate` |
| v0.2.x blocks in the JSON | the `findings` array |
| `-v`, `--verbose` | `PLUMBER_LOG_LEVEL=debug` |

The release notes also say that a CLI run no longer reads imports or settings unless asked. The Action and the
component get inputs for `--resolve-depth` and `--sanity` at the switch, on by default, so their users keep today's
coverage.

## Bugs found, to fix on `main`

- Unknown top-level keys of `.plumber.yaml` are ignored without a warning
  (`ValidateKnownKeys` only walks `controls`); `docs/plumber-yaml-v2-migration.md:116` says they warn.
- `controlsConfigIsZero` (`configuration/v1_to_v2.go:70`) checks 25 of the 42 control fields, so a v1
  file whose `controls:` only holds GitHub controls is not converted and gets no warning.
- `docs/plumber-yaml-v2-migration.md` lists `pipelineMustIncludeComponent` as a GitHub example (it is
  GitLab only) and calls 0.3.x current.
- `templates/plumber.yml:47` mentions a `sarif_file` input the component doesn't have.
- The comments at `configuration/plumberconfig.go:220` and `:276` describe an `enabledControls`
  allowlist and an "absent means enabled" rule that the code doesn't have.
