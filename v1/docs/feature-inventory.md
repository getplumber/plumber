# Feature inventory

Every command, flag, output format and `.plumber.yaml` key of the CLI on `release/v1`, with a
proposed decision for each: keep, merge, deprecate or remove. It answers
[getplumber/monorepo#683](https://github.com/getplumber/monorepo/issues/683).

The decisions are applied as each command is rewritten under `v1/`, in the order of
[project-structure.md](project-structure.md) (rule 2 of [AGENTS.md](../AGENTS.md) forbids editing
`cmd/`). v1 is a major release: the new binary drops what this file removes or deprecates, with no
warning release first (see [Removals in v1](#removals-in-v1)). Bugs found on the way are listed at the end; they are fixed on `main`, like any fix
outside `v1/`. [new-features.md](new-features.md) lists what v1 adds or changes, built or planned.

Column meanings:

- Docs: where a user can read about it. "help" means only the `--help` text.
- Rows: the rows of the v1 suite that run it (`test/v0/local` test and row names, or `e2e` for the
  rows of `test/v0/e2e`). `TestHelpFlag` rows are left out, since every command has one.
- Users: the integrations that pass it: the GitHub Action (`action.yml`), the GitLab component
  (`templates/plumber.yml`, through `PLUMBER_ANALYZE_*` variables) and the self-scan workflow
  (`.github/workflows/plumber-action.yml`).

## Commands

| Command | Defined in | Docs | Rows | Decision | Why |
|---|---|---|---|---|---|
| `analyze [TARGET]` | `cmd/analyze_gitlab.go` | README | `TestAnalyze/*`, e2e | keep | The product. |
| `capabilities` | `cmd/capabilities.go` | README | `TestRoot/capabilities` | keep | Parent of `defaults`. |
| `capabilities defaults` | `cmd/capabilities.go` | README, `docs/PBOM.md` | `TestRoot/capabilities-defaults` | keep | Starting point for the `capabilities` key. |
| `catalog` | `cmd/catalog.go` | none | `TestRoot/catalog` | keep, document | The platform and the docs site read its JSON (comment at `cmd/catalog.go:21`). README never names it. |
| `completion <shell>` | cobra | help | `TestCompletion/*` | keep | Built into cobra, costs nothing. |
| `config` | `cmd/config.go` | README | `TestConfig/config` | keep | Parent of the config subcommands. |
| `config view` | `cmd/config.go` | help | `TestConfig/config-view-*` | keep, absorb `resolve` | Shows the effective config. |
| `config resolve` | `cmd/config_resolve.go` | help | `TestConfig/config-resolve*` | merge into `view` | Same loading and marshalling as `view`; it only adds `-o`. `view -o FILE` (no color) covers it. |
| `config diff` | `cmd/config.go` | help | `TestConfig/config-diff*` | keep, fix | Compares raw keys with the default and ignores `extends`, so an overlay shows every missing key as removed. |
| `config generate` | `cmd/config.go` | README | `TestConfig/config-generate*` | keep | Full commented template; `--overlay` writes the minimal starter. |
| `config init` | `cmd/init.go` | README | `TestConfig/config-init-*` | keep | Interactive counterpart of `generate --overlay`. Refuses to run without a TTY or when `CI` is set. |
| `config migrate` | `cmd/config_migrate.go` | `docs/plumber-yaml-v2-migration.md` | `TestConfig/config-migrate*` | keep, align flags | Needed while v1 files exist. Flags differ from its siblings (see below). |
| `config slim` | `cmd/config_slim.go` | help | `TestConfig/config-slim*` | keep | Inverse of `resolve`. |
| `config validate` | `cmd/config.go` | README | `TestConfig/config-validate-*` | keep | |
| `explain [CODE \| -a N]` | `cmd/explain.go`, `cmd/explain_attack.go` | README | `TestExplain/*` | keep | |
| `score-compare` | `cmd/score_compare.go` | `docs/scoring-v4-migration.md` | `TestScoreCompare/*` | remove | Hidden. Its own comment calls it "a Radar operational tool, not a user-facing analyze workflow" (`cmd/score_compare.go:378`). It belongs in an internal tool. |
| `version` | `cmd/version.go` | README | `TestRoot/version*` | keep, add `--json` and `--short` | Only the command prints the version: `plumber --version` stays an unknown flag (`TestRoot/version-flag-unsupported`). It follows golangci-lint's `version`, without `--debug`: one line with the version, Go version, commit and date, `--json` for the same as JSON, `--short` for the version alone. |
| `help` | cobra | help | `TestRoot/help*` | keep | |

### Flags of commands other than `analyze`

| Flag | Commands | Decision | Why |
|---|---|---|---|
| `-v`, `--verbose` (global) | all | replace with `PLUMBER_LOG_LEVEL` | The variable sets the level of the zerolog logger: `debug`, `info` (the default), `warn` or `error`; any other value means `info`, as golangci-lint's `LOG_LEVEL`. See "Removals in v1". |
| `--no-descriptions` | `completion <shell>` | keep | cobra built-in. |
| `-c`, `--config` | `config view/diff/resolve/slim/validate` | keep | |
| `--no-color` | `config view/diff` | keep | |
| `--explain` | `config view` | keep | Prints its lines in random order; the row sorts them (known quirk). |
| `--fail-warnings` | `config validate` | keep | Same meaning as on `analyze`. |
| `-o`, `--output`; `-f`, `--force`; `--overlay` | `config generate/init/resolve/slim` | keep | |
| `--input`, `--output`, `--in-place` | `config migrate` | deprecate `--input`, add `-c/--config` and `-o` | Every other config subcommand reads its file with `-c/--config` and writes with `-o`. |
| `--all`, `--list`, `--json` | `explain` | keep | `--all --json` overlaps `catalog` on issue codes only; `catalog` also carries controls and schemas. |
| `-a`, `--attack`; `--project`; `--provider`; `--run` | `explain` | keep | |
| `--input`, `--output` | `score-compare` | remove | With the command. |

## `analyze` flags

Every `analyze` flag also reads `PLUMBER_ANALYZE_<FLAG>` (the map at `cmd/analyze_gitlab.go:631`).
The GitLab component relies on this and passes nothing on the command line. Keep it.

The flags that decide what a run checks also get a key in the `analyze:` section of
`.plumber.yaml`, named in the Decision column: a flag wins over its variable, which wins over the
file. The flags that describe one run (target, project, branch, URLs, outputs, publish, tokens)
stay flags only ([Configuration](project-structure.md#configuration)).

| Flag | Docs | Rows | Users | Decision | Why |
|---|---|---|---|---|---|
| `--gitlab-url` | help | | component | keep | |
| `--github-url` | help | | Action | keep | GitHub Enterprise Server. |
| `--project` | help | `analyze-*-no-token` | Action, component | keep | |
| `--provider` | help | `analyze-bad-provider` | | keep | Needed when the host doesn't tell. |
| `--branch` | help | e2e | component | keep | |
| `--config` | help | `analyze-missing-config` | Action, component | keep | |
| `--min-points`, `--min-score` | README, `docs/scoring.md` | `analyze-bad-min-*` | Action, component | keep, add per-stage gates, key `min_points`, `min_score` | The score gate. `--min-score A` gates the overall score; `--min-score static=A,depth=C,sanity=A` gates each stage ([analyze-flow.md](analyze-flow.md#evaluation-score-outputs-and-exit-code)). A gate on a stage that is off is a usage error. |
| `--threshold` | `docs/scoring.md` (deprecated) | `analyze-bad-threshold` | Action and component pass it when not 100 | remove | Deprecated since the gate moved to the score (2026-07-09). It already prints a warning (`cmd/analyze_gitlab.go:710`). Drop it from the Action and the component first. |
| `--print` | help | | component | keep | |
| `-o`, `--output` | README | e2e | Action, component, self-scan | keep | |
| `--csv` | README, `docs/FINGERPRINT.md` | | | keep | Documented, no integration passes it. |
| `--ocsf` | README, `docs/OCSF.md` | | | keep | Same. |
| `--sarif` | README | | Action (uploaded to Code Scanning), self-scan | keep | |
| `--junit` | README | | | keep | GitLab test report, new on `main` in 0.7.35. |
| `--glsast` | README | | component | keep, warn on GitHub | Written on GitHub too, where nothing reads a GitLab SAST report. |
| `--pbom`, `--pbom-cyclonedx` | README, `docs/PBOM.md` | | Action, component | keep | |
| `--mr-comment` | none | | component | keep, warn on GitHub | GitLab only. On GitHub it is ignored without a word (`provider/github.go:149`). |
| `--badge` | none | | component | keep, warn on GitHub | Same as `--mr-comment`. |
| `--ci-config-path` | help | | component | keep, warn on GitHub | Only the GitLab path reads it. |
| `--score` | `docs/scoring.md`, `docs/PBOM.md` (deprecated) | | component (input documented as a no-op) | remove | Does nothing: the banner is on by default (`cmd/analyze_shared.go:471`). Its help still describes behavior. |
| `--score-point` | help | | Action (`score: true`), component, self-scan | keep | The only live score-display flag once `--score` goes. A rename to `--score-details` could come with the removal of `--score`. |
| `--score-profile` | `docs/scoring.md`, `docs/scoring-v4-migration.md` | `analyze-bad-score-profile` | | keep, key `score_profile` | `v4` is the default. Drop `v3` once Radar no longer compares the two; until then nothing to do. |
| `--score-push`, `--score-endpoint` | README (through inputs) | | Action, component | keep | |
| `--platform`, `--platform-allow-http` | `docs/platform-push-testing.md` | `analyze-platform-plain-http` | Action, component | keep | |
| `--controls`, `--skip-controls` | help | `analyze-unknown-*`, e2e | Action, component | keep, key `controls`, `skip_controls` | |
| `--no-controls` | README | `analyze-no-controls-with-controls` | | keep | PBOM-only runs. |
| `--fail-warnings` | README | | Action, component, self-scan | keep, key `fail_warnings` | |
| `--resolve-depth N\|max` (new) | none yet | | Action, component (default `max`) | add, default 0, key `resolve_depth` | Fetches imported actions, reusable workflows, includes and components down to N levels, or with `max` until nothing is left or the run reaches its budget of 100. Today every run resolves them with no depth limit; the rewrite makes a CLI run static by default ([analyze-flow.md](analyze-flow.md)). On GitLab the server merges the includes, so the depth is 0 or `max`. |
| `--sanity` (new) | none yet | | Action, component (default on) | add, default `false`, key `sanity` | Reads branch protection, rulesets, project settings and, on GitHub, environments, workflow states and default token permissions. Today a run reads them whenever a control needs them, and the GitHub ones on every run. The e2e rows 501 and 505 (both providers) and 503, 506 and 601 (GitLab) need it. |

The long help of `analyze` has a hand-written "Optional flags" list next to cobra's own list. It has
drifted: it lacks `--csv`, `--ocsf`, `--sarif`, `--glsast`, `--platform` and
`--platform-allow-http`, and it describes `--badge` and `--mr-comment` differently from the flag
usage. Proposed: delete the hand-written list and keep the examples and exit codes.

## Output formats

| Output | Format | Docs | Users | Decision | Why |
|---|---|---|---|---|---|
| Text report on stdout | | README | everyone | keep | |
| `--output` JSON | no schema version key; `cliVersion` and `plumberScore.profileId` | README, several docs | Action, component, `explain --run` | keep, add a schema version and the three scores | Consumers can't tell report shapes apart today. The Static, Depth and Sanity scores sit next to the overall score, which stays in `plumberScore`. |
| v0.2.x per-control blocks in the JSON (`*Result`, `cmd/legacy_json*.go`) | same file as `--output` | none | unknown | remove | Spliced into the JSON outside platform mode; the flat `findings` array is deleted to make room (`cmd/analyze_gitlab.go:1197`). The new report keeps `findings` as its only shape. Before the json output step, search the Action, the component, the platform and Radar for a reader. |
| CSV | `cmd/csv.go` | README | | keep | |
| OCSF | OCSF 1.8.0 | `docs/OCSF.md` | | keep | |
| SARIF | 2.1.0 | README | Action | keep | |
| GitLab SAST | schema 15.0.4 | README | component | keep | |
| PBOM | `pbomVersion` 1.0.0 | `docs/PBOM.md` | Action, component | keep | |
| PBOM CycloneDX | CycloneDX 1.5 | `docs/PBOM.md` | Action, component | keep | |
| Run cache (`<user cache>/plumber/runs`) | same bytes as `--output` | `docs/scoring.md` | `explain -a` | keep | Written on every run. |
| MR comment, badge | GitLab API | none | component | keep | |
| Score push | hosted score service | README (through inputs) | Action, component | keep | |
| Platform push | contract `schema_version: 1` | `docs/platform-push-testing.md` | Action, component | keep | |

## `.plumber.yaml` keys

| Key | Docs | Decision | Why |
|---|---|---|---|
| `version` | README, migration doc | keep | |
| `analyze` (new) | none yet | add | `resolve_depth`, `sanity`, `min_score`, `min_points`, `fail_warnings`, `controls`, `skip_controls`, `score_profile`: the `analyze` flags that decide what a run checks. A platform admin sets them here; platform mode forces none. |
| `extends: plumber:default` | README, default config comments | keep, document in the migration doc | |
| `gitlab.controls`, `github.controls` | README, `docs/GITLAB_ISSUES.md`, `docs/GITHUB_ISSUES.md` | keep | |
| `<provider>.auth.requireAuth` | none | remove | Parsed (`configuration/plumberconfig.go:303`) and never read. |
| `capabilities` | `docs/PBOM.md`, default config comments | keep | Ignored in platform mode. |
| top-level `controls` (schema v1) | migration doc | remove (turn into an error) | Converted with a warning that already says v1 support will be removed; the migration doc promises rejection in 1.0.0. `config migrate` handles the upgrade. |
| top-level `engine` | migration doc | remove (turn into an error) | Ignored with a warning today. Goes with `controls`. |
| `includePlumberDefaults` (per control) | default config comments | keep | Only on the two allowlist controls, only with `extends`. |
| `releaseWorkflowsMustNotRestoreUntrustedCache` (renamed) | `docs/GITHUB_ISSUES.md` | keep the warning, remove with v1 | `config migrate` renames it. |
| `pipelineMustNotLeakSecretsInConfig` (removed control) | `docs/GITHUB_ISSUES.md` | keep the warning, remove with v1 | |

Controls themselves are out of scope here: 26 GitLab and 26 GitHub controls ship, and 27 GitHub
controls are benched in `configuration/registry.go`. Their future belongs to the control work.

### Key names in v1

Every key of v1's `.plumber.yaml` is snake_case. A control sits at its path in the provider's
section, `<provider>.<topic>.<name>`, the name the CLI, the report and the Rego package use
(`github.container.image_must_not_use_forbidden_tags`). There is no `controls:` level under the
provider. A v0 file has keys v1 doesn't know, and `config migrate` will rewrite it.

Top level and `analyze`:

| v0 | v1 |
|---|---|
| `version`, `extends` | `version`, `extends` |
| `gitlab.controls.<name>`, `github.controls.<name>` | `gitlab.<topic>.<name>`, `github.<topic>.<name>` (table below) |
| `mise` | `mise`, fields in snake_case (`lockfile.require_checksums`, `exempt_packages`, …). `enabled` is required in the section and in each check; v0 reads a missing one as on, so `config migrate` writes `enabled: true` |
| `capabilities` | `capabilities` (its keys are already snake_case) |
| none (`analyze` is new) | `analyze`: `resolve_depth`, `sanity`, `min_score`, `min_points`, `fail_warnings`, `controls`, `skip_controls`, `score_profile` |

Every control keeps its `enabled` field. Other fields go from camelCase to snake_case
(`trustedUrls` → `trusted_urls`, `includePlumberDefaults` → `include_plumber_defaults`), with one
rename the tracer made: `containerImagesMustBePinnedByDigest` → `must_be_pinned_by_digest`.

Controls (G: GitLab, H: GitHub):

| v0 key | v1 path | On |
|---|---|---|
| `containerImageMustNotUseForbiddenTags` | `container.image_must_not_use_forbidden_tags` | G H |
| `containerImageMustComeFromAuthorizedSources` | `container.image_must_come_from_authorized_sources` | G |
| `branchMustBeProtected` | `protection.branch_must_be_protected` | G H |
| `tagMustBeProtected` | `protection.tag_must_be_protected` | G H |
| `mergeRequestApprovalRulesMustRequireMinimumApprovals` | `merge_request.approval_rules_must_require_minimum_approvals` | G |
| `mergeRequestApprovalRulesMustCoverAllProtectedBranches` | `merge_request.approval_rules_must_cover_all_protected_branches` | G |
| `mergeRequestApprovalSettingsMustBeCompliant` | `merge_request.approval_settings_must_be_compliant` | G |
| `mergeRequestSettingsMustBeCompliant` | `merge_request.settings_must_be_compliant` | G |
| `numberOfProjectMembersMustRespectQuota` | `project.members_must_respect_quota` | G |
| `projectMustHaveSecurityPolicySource` | `project.must_have_security_policy_source` | G |
| `cicdVariablesMustBeProtected` | `variables.must_be_protected` | G |
| `cicdVariablesMustBeMasked` | `variables.must_be_masked` | G |
| `externalRefsMustNotCollide` | `pipeline.external_refs_must_not_collide` | G H |
| `pipelineMustNotEnableDebugTrace` | `pipeline.must_not_enable_debug_trace` | G H |
| `pipelineMustNotExecuteUnverifiedScripts` | `pipeline.must_not_execute_unverified_scripts` | G H |
| `pipelineMustNotUseDockerInDocker` | `pipeline.must_not_use_docker_in_docker` | G H |
| `securityJobsMustNotBeWeakened` | `pipeline.security_jobs_must_not_be_weakened` | G H |
| `jobsMustRunOnAuthorizedRunners` | `pipeline.jobs_must_run_on_authorized_runners` | G H |
| `pipelineMustNotIncludeHardcodedJobs` | `pipeline.must_not_include_hardcoded_jobs` | G |
| `pipelineMustNotOverrideJobVariables` | `pipeline.must_not_override_job_variables` | G |
| `pipelineMustNotUseUnsafeVariableExpansion` | `pipeline.must_not_use_unsafe_variable_expansion` | G |
| `pipelineMustIncludeComponent` | `pipeline.must_include_component` | G |
| `pipelineMustIncludeTemplate` | `pipeline.must_include_template` | G |
| `includesMustBeUpToDate` | `includes.must_be_up_to_date` | G |
| `includesMustNotUseForbiddenVersions` | `includes.must_not_use_forbidden_versions` | G |
| `componentMustComeFromAuthorizedSources` | `components.must_come_from_authorized_sources` | G |
| `functionMustComeFromAuthorizedSources` | `functions.must_come_from_authorized_sources` | G |
| `actionsMustBePinnedByCommitSha` | `actions.must_be_pinned_by_commit_sha` | H |
| `githubActionMustComeFromAuthorizedSources` | `actions.must_come_from_authorized_sources` | H |
| `actionsMustNotBeArchived` | `actions.must_not_be_archived` | H |
| `actionRefsMustExistUpstream` | `actions.refs_must_exist_upstream` | H |
| `actionsMustNotCarryKnownCVEs` | `actions.must_not_carry_known_cves` | H |
| `actionsMustNotExecuteMutableRemoteCode` | `actions.must_not_execute_mutable_remote_code` | H |
| `checkoutMustNotPersistCredentials` | `secrets.checkout_must_not_persist_credentials` | H |
| `reusableWorkflowsMustNotInheritSecrets` | `secrets.reusable_workflows_must_not_inherit` | H |
| `workflowMustNotExportEntireSecretsContext` | `secrets.workflow_must_not_export_entire_context` | H |
| `workflowMustNotInjectUserInputInScripts` | `workflow.must_not_inject_user_input_in_scripts` | H |
| `workflowMustNotWriteUntrustedContentToGitHubEnv` | `workflow.must_not_write_untrusted_content_to_github_env` | H |
| `workflowMustNotUseDangerousTriggers` | `workflow.must_not_use_dangerous_triggers` | H |
| `pullRequestTargetMustNotCheckoutHead` | `workflow.pull_request_target_must_not_checkout_head` | H |
| `untrustedTriggersMustNotWriteCache` | `workflow.untrusted_triggers_must_not_write_cache` | H |
| `workflowsMustDeclarePermissions` | `workflow.must_declare_permissions` | H |
| `workflowMustNotGrantPermissionsWriteAll` | `workflow.must_not_grant_permissions_write_all` | H |
| `workflowMustIncludeRequiredActions` | `workflow.must_include_required_actions` | H |
| `workflowsMustBeValid` | `workflow.must_be_valid` | H |

The 27 benched GitHub controls get their path when they leave the bench.

## Removals in v1

The new binary drops each item below outright. Nothing warns first: the new binary first ships at
the switch step, so a warning release from it can't come before the removal. `CHANGELOG.md` and a
v1 migration guide list every item with its replacement. The suite runs both binaries until the
switch, so the rows of the old behavior stay until then.

| Item | Replacement | Golden rows that change at the switch |
|---|---|---|
| `analyze --threshold` | `--min-score` or `--min-points`; the Action and the component stop passing it | `TestAnalyze/analyze-bad-threshold` (removed or turned into an unknown-flag row), `TestHelpFlag/help-flag-analyze` |
| `analyze --score` | none: the banner is on by default | `TestHelpFlag/help-flag-analyze` |
| `score-compare` | an internal tool for Radar | `TestScoreCompare/*` and `TestHelpFlag/help-flag-score-compare` removed; `TestExplain` keeps its inputs under a new folder name |
| `config resolve` | `config view -o` | `TestConfig/config-resolve*`, `TestHelpFlag/help-flag-config-resolve`, `help-flag-config`, `help-flag-config-view` |
| `config migrate --input` | `-c/--config` | `TestHelpFlag/help-flag-config-migrate` |
| `auth.requireAuth` | none: it never did anything | none |
| top-level `controls` and `engine` | `config migrate` | `TestConfig/config-validate-legacy` (becomes an error); `TestConfig/config-migrate*` unchanged |
| v0.2.x blocks in the JSON | the `findings` array | e2e goldens (their `report` loses the blocks) |
| `-v`, `--verbose` | `PLUMBER_LOG_LEVEL=debug`; `-v` stays unused | `TestRoot/version-verbose` stays in `test/v0/local`; `test/v1/local` has no such row, and its `--help` rows have no `-v` |

## Follow-up during the rewrite

1. Apply the decisions above as each command is rewritten, and list the removals in the v1
   migration guide.
2. Delete the hand-written flag list from the `analyze` long help.
3. Add `version --json` and `--short`, the JSON schema version key and the GitHub warnings for `--glsast`,
   `--mr-comment`, `--badge` and `--ci-config-path`.
4. Document `catalog` in the README, and `extends` and `capabilities` in the migration doc.
5. Static by default: the Action and the component get inputs for `--resolve-depth` and
   `--sanity` at the switch step, with the defaults `max` and on, so their users keep today's
   coverage. The release notes say that a CLI run no longer reads imports or settings unless
   asked.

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
