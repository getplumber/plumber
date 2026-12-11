# One control per topic

Status: approved (2026-12-10). Comes after the next sync from `main` and before
monorepo#796, in its own issue and PR.

## Why

v1 has 26 controls on GitHub and 26 on GitLab, with names such as
`pipeline.must_not_use_docker_in_docker`. Fewer controls are friendlier and far easier to understand.
Each topic becomes one control, so a user learns 6 names on GitHub and 9 on GitLab.

## Goals and non-goals

- `--controls`, the report and the docs name a topic: `container`, never
  `container.image_must_not_use_forbidden_tags`.
- A user can still turn off one check of a control, in the file.
- No check is added, removed or changed. A finding keeps its ISSUE code, severity and message.
- Not covered here:
  - the catalog, the `CTRL-` ids and moving the severities from Rego to Go (#796)
  - reading the file and migrating a v0 one (#798)
  - the 27 benched GitHub controls (#934)

## Approaches

- **A. A control holds named checks (picked).** Each check has its own `enabled` and settings, as in
  `mise`. Every control has the same shape, at the cost of one more level in the file.
- **B. A control holds only settings.** The file is shorter, but each check turns off in its own way,
  and the 10 checks of GitLab's `pipeline` share one flat list of keys.
- **One `enabled` per topic, and checks skipped by ISSUE code.** Dropped: a user would have to look
  codes up to read their own file.

## The file

```yaml
github:
  container:
    enabled: true
    forbidden_tags:
      enabled: true
      tags: [latest, dev]
      must_be_pinned_by_digest: true
```

- A check runs when its control and the check are both on.
- Every control is on in the built-in default, even when all its checks are off, as in GitLab's
  `merge_request`. Turning on one check is then enough to run it.
- A check that is off by default today stays off.
- A key left out keeps its default. `mise` still requires `enabled`
  ([ADR 0011](../../adr/0011-what-the-built-in-default-leaves-out.md)).

## Names

A check is named after what it flags or what it requires. The settings inside a check keep their names.
G is GitLab, H is GitHub.

| Control | Check | Today | On |
|---|---|---|---|
| `container` | `forbidden_tags` | `image_must_not_use_forbidden_tags` | G H |
| | `authorized_sources` | `image_must_come_from_authorized_sources` | G |
| `protection` | `branches` | `branch_must_be_protected` | G H |
| | `tags` | `tag_must_be_protected` | G H |
| `pipeline` | `colliding_refs` | `external_refs_must_not_collide` | G H |
| | `debug_trace` | `must_not_enable_debug_trace` | G H |
| | `unverified_scripts` | `must_not_execute_unverified_scripts` | G H |
| | `docker_in_docker` | `must_not_use_docker_in_docker` | G H |
| | `weakened_security_jobs` | `security_jobs_must_not_be_weakened` | G H |
| | `authorized_runners` | `jobsMustRunOnAuthorizedRunners`, which the sync brings | G H |
| | `hardcoded_jobs` | `must_not_include_hardcoded_jobs` | G |
| | `overridden_variables` | `must_not_override_job_variables` | G |
| | `unsafe_variable_expansion` | `must_not_use_unsafe_variable_expansion` | G |
| | `required_components` | `must_include_component` | G |
| | `required_templates` | `must_include_template` | G |
| `merge_request` | `minimum_approvals` | `approval_rules_must_require_minimum_approvals` | G |
| | `approval_coverage` | `approval_rules_must_cover_all_protected_branches` | G |
| | `approval_settings` | `approval_settings_must_be_compliant` | G |
| | `merge_settings` | `settings_must_be_compliant` | G |
| `project` | `member_quota` | `members_must_respect_quota` | G |
| | `security_policy_source` | `must_have_security_policy_source` | G |
| `variables` | `protected` | `must_be_protected` | G |
| | `masked` | `must_be_masked` | G |
| `includes` | `outdated` | `must_be_up_to_date` | G |
| | `forbidden_versions` | `must_not_use_forbidden_versions` | G |
| `components` | `authorized_sources` | `must_come_from_authorized_sources` | G |
| `functions` | `authorized_sources` | `must_come_from_authorized_sources` | G |
| `actions` | `pinned_by_sha` | `must_be_pinned_by_commit_sha` | H |
| | `authorized_sources` | `must_come_from_authorized_sources` | H |
| | `archived` | `must_not_be_archived` | H |
| | `missing_refs` | `refs_must_exist_upstream` | H |
| | `known_cves` | `must_not_carry_known_cves` | H |
| | `mutable_remote_code` | `must_not_execute_mutable_remote_code` | H |
| `secrets` | `persisted_credentials` | `checkout_must_not_persist_credentials` | H |
| | `inherited_secrets` | `reusable_workflows_must_not_inherit` | H |
| | `exported_context` | `workflow_must_not_export_entire_context` | H |
| `workflow` | `script_injection` | `must_not_inject_user_input_in_scripts` | H |
| | `env_injection` | `must_not_write_untrusted_content_to_github_env` | H |
| | `dangerous_triggers` | `must_not_use_dangerous_triggers` | H |
| | `untrusted_checkout` | `pull_request_target_must_not_checkout_head` | H |
| | `untrusted_cache_writes` | `untrusted_triggers_must_not_write_cache` | H |
| | `missing_permissions` | `must_declare_permissions` | H |
| | `write_all_permissions` | `must_not_grant_permissions_write_all` | H |
| | `required_actions` | `must_include_required_actions` | H |
| | `invalid_workflows` | `must_be_valid` | H |

`mise` keeps its shape and names.

## The code

- **`pkg/config/github` and `gitlab`:** each topic struct embeds `control.Toggle`. Its checks become
  values instead of pointers, as in `mise`, so `enabled` is the only way to turn one off.
- **`internal/policy`:** a `Control` has a name and the list of its checks, each with a name and a
  config. `controls.go` of each provider builds that list and leaves out the checks that are off.
  `enabled` is therefore read from this PR on, not from step 7. The engine keeps its own model
  ([ADR 0009](../../adr/0009-the-policy-engine-has-its-own-model.md)).
- **`--controls`:** takes control names. Naming a control that is off, or whose checks are all off, is
  the error a turned-off control gives today.
- **Rego:** one package per check, `github.container.forbidden_tags`. `plumber.rego` runs each check of
  each control and sets the finding's `control` to the control's name, `container`.
- **Report:** no new key. The ISSUE code already says which check raised the finding.

## Tests

- Goldens: `control` changes in the four `test/v1/e2e` reports, which run `--controls container`, and the
  list of valid names changes in `TestAnalyze/analyze-unknown-control`. No finding is added or lost.
- Go: a control that is off, a check that is off, and a control whose checks are all off. The test that
  compares the mapping with the policies stays, now per check.
- Rego: `plumber_test.rego` covers a control with two checks.

## Docs

`config-reference.md`, `project-structure.md`, `feature-inventory.md` (the v0 to v1 table),
`new-features.md`, and the Layout and e2e parts of `AGENTS.md`. A new ADR records why a control is a
topic. The maintainer regenerates the three comparison documents.

## Consequences

- `--controls` can no longer run a single check. A user turns the other checks off in the file.
- An e2e row runs the whole control, so a fixture that breaks two checks of one topic shows both.
- The platform stores its policies per v0 control, each with a permanent `CTRL-` id. Several of them now
  map to one v1 control, so #796 has to settle the ids before the platform moves.
