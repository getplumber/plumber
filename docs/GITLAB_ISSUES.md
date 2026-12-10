# GitLab CI/CD rule catalog

Reference for rules Plumber runs against GitLab CI/CD pipelines. Each
entry gives the trigger, the risk, and a compilable **before / after**
remediation so you can drop the fix in without reading the upstream
docs. This catalog is seeded incrementally as rules are documented;
absence from this file does not mean a rule doesn't exist — see
[`control/codes.go`](../control/codes.go) for the full list.

## Hidden jobs

A job whose name starts with a dot (`.base`) is a template: GitLab never runs
it, and the job that extends or references it carries the resolved content.
Plumber therefore judges the job that runs, under its own name, and does not
report the template beside it, nor a template nothing extends. One rule also
reads hidden jobs: ISSUE-205 (a CI variable overridden in the configuration),
because it is about what the file's author wrote and an override written in a
template reaches the real job through `extends`. It reports the template only
when a job that runs ends up with the override.

Redefining the `rules` of a component's hidden template counts as redefining
those of every job that inherits them: ISSUE-410 (a security job weakened)
reports the job that runs.

## Table of contents

### Pipeline composition — `4xx`

| Code | Name | Severity |
| :--- | :--- | :--- |
| [ISSUE-414](#issue-414--component-authorized-sources) | `component-authorized-sources` | high |
| [ISSUE-415](#issue-415--function-authorized-sources) | `function-authorized-sources` | high |

### Access & authorisation — `5xx`

| Code | Name | Severity |
| :--- | :--- | :--- |
| [ISSUE-510](#issue-510--tag-unprotected) | `tag-unprotected` | **critical** |
| [ISSUE-511](#issue-511-issue-512--runner-unauthorized-runner-unknowable) | `runner-unauthorized` | high |
| [ISSUE-512](#issue-511-issue-512--runner-unauthorized-runner-unknowable) | `runner-unknowable` | high |

### Package managers and lockfiles — `10xx` (mise)

| Code | Name | Severity |
| :--- | :--- | :--- |
| [ISSUE-1001](#issue-10xx--mise-en-place) | `mise-lockfile-missing` | high |
| [ISSUE-1002](#issue-10xx--mise-en-place) | `mise-lockfile-disabled` | high |
| [ISSUE-1003](#issue-10xx--mise-en-place) | `mise-tool-not-locked` | high |
| [ISSUE-1004](#issue-10xx--mise-en-place) | `mise-checksum-missing` | high |
| [ISSUE-1005](#issue-10xx--mise-en-place) | `mise-provenance-untrusted` | medium |
| [ISSUE-1006](#issue-10xx--mise-en-place) | `mise-provenance-missing` | medium |
| [ISSUE-1007](#issue-10xx--mise-en-place) | `mise-platform-not-locked` | low |
| [ISSUE-1008](#issue-10xx--mise-en-place) | `mise-lockfile-outdated-format` | low |
| [ISSUE-1009](#issue-10xx--mise-en-place) | `mise-tool-versions-unlocked` | medium |
| [ISSUE-1010](#issue-10xx--mise-en-place) | `mise-missing` | medium |
| [ISSUE-1011](#issue-1011-and-issue-1012--mise-versions) | `mise-version-forbidden` | high |
| [ISSUE-1012](#issue-1011-and-issue-1012--mise-versions) | `mise-version-unreadable` | high |
| [ISSUE-1013](#issue-1013-to-issue-1016--mise-sources) | `mise-tool-untrusted` | high |
| [ISSUE-1014](#issue-1013-to-issue-1016--mise-sources) | `mise-registry-untrusted` | high |
| [ISSUE-1015](#issue-1013-to-issue-1016--mise-sources) | `mise-replacement-untrusted` | high |
| [ISSUE-1016](#issue-1013-to-issue-1016--mise-sources) | `mise-option-untrusted` | medium |
| [ISSUE-1018](#issue-10xx--mise-en-place) | `mise-download-not-locked` | high |
| [ISSUE-1019](#issue-10xx--mise-en-place) | `mise-local-config-committed` | high |
| [ISSUE-1017](#issue-1017--mise-tasks-missing) | `mise-tasks-missing` | medium |

### Run / output conventions

- Every finding prints a clickable `↳ at <file>:<line>` — `Ctrl+click`
  in a VS Code terminal opens the exact job.
- Severity counts drive the **Plumber score** (A–E).
- To turn a rule off, either disable its `ControlName` in
  `.plumber.yaml` or pass `--skip-controls <control-name>`. The
  mapping lives in [`control/codes.go`](../control/codes.go).

---

## ISSUE-10xx — `mise-en-place`

**Control:** `mise-en-place`, configured by the top-level `mise` block

Many teams use [mise](https://mise.jdx.dev) to pin the tools their CI
runs (terraform, linters, scanners, runtimes). The workflow then shrinks to
`mise install`, and what CI installs is decided by `mise.toml` and
`mise.lock`. This check reads both files from the local checkout, or,
without one (a remote `--project` run), from the repository at the analyzed
commit through the GitHub or GitLab API. It never runs mise.

Every committed mise config is checked, in any directory. The walk skips
`.git`, `node_modules`, `vendor`, hidden directories other than `.config`
and `.mise`. A mise local config (`*.local.toml`) that git tracks is
ISSUE-1019; this check does not judge it as a config, but the versions
and sources checks do, since mise loads it. An untracked one, a
developer's own, is not read at all. Each config pairs with the
lockfile next to it (`mise.toml` and `mise.lock`, `mise.<env>.toml` and
`mise.<env>.lock`, a `conf.d/` fragment and the `mise.lock` of the
directory holding `conf.d/`). When the root config sets
`[monorepo] lockfile = true`, subproject configs pair with the root
lockfiles.

Codes are numbered in sequence across the control. Each one has a
`subject` in the catalog, so the codes of one check can be filtered
together.

| Code | Subject | Finding | Severity |
| :--- | :--- | :--- | :--- |
| ISSUE-1001 | lockfile | A config declares `[tools]` but its lockfile is not committed | high |
| ISSUE-1002 | lockfile | A config sets `[settings] lockfile = false` | high |
| ISSUE-1003 | lockfile | A tool request has no lock entry whose `specifiers` contain it | high |
| ISSUE-1004 | lockfile | A locked download has a `url` but no `checksum` (`requireChecksums`) | high |
| ISSUE-1005 | lockfile | A locked download records a `provenance` kind outside `trustedProvenance` | medium |
| ISSUE-1006 | lockfile | A locked download of a backend in `requireProvenance` has no `provenance` | medium |
| ISSUE-1007 | lockfile | A tool that locks downloads misses a platform in `requiredPlatforms` | low |
| ISSUE-1008 | lockfile | `lockfile_version` is below `minimumLockfileVersion` | low |
| ISSUE-1009 | lockfile | A tool is declared in asdf's `.tool-versions` and in no mise config of the same directory | medium |
| ISSUE-1010 | presence | `required: true` and the repository has no mise config | medium |
| ISSUE-1018 | lockfile | A tool is locked with no download data (`requireChecksums`): a binary backend (aqua, github, gitlab, ubi, http) with no platform table, or a platform with neither `url` nor `checksum` | high |
| ISSUE-1019 | lockfile | A mise local config (`mise.local.toml`, `mise.<env>.local.toml`, `config.local.toml`, `conf.d/*.local.toml`) is committed; [mise says it must not be](https://mise.jdx.dev/glossary.html#mise-local-toml) | high |

ISSUE-1003 fails closed. A request Plumber cannot read statically (a
`{{ ... }}` template), an unquoted version (`node = 24`, which mise
itself rejects) and a format 0 lockfile (it records no `specifiers`)
are reported as not locked, never passed.

A mise file that cannot be read stops the run with an error and no
report: a config or lockfile that is not valid TOML, a file over 2 MiB,
or a symlink that points outside the repository, at a device, or
nowhere. Plumber reads every mise file first, then lists every file that
failed in one error. A symlink that resolves to a file inside the
repository is followed, as mise follows it. Files under `exemptPaths` do
not stop the run, unless a checked config pairs with that lockfile.

`.tool-versions` is read for ISSUE-1009 only, so only when the lockfile
check runs. An asdf plugin name that mise reads as one of its tools
(`nodejs` for `node`, `golang` for `go`) counts as that tool.
Idiomatic version files (`.nvmrc`, `.node-version`, `.python-version`
and the like), which mise reads only for the tools listed in its
`idiomatic_version_file_enable_tools` setting, are not read.

`[settings] lockfile = false` applies to every config below it that
does not set `lockfile` itself, as mise applies it. ISSUE-1002 is raised
on the config that sets it. A subproject that inherits it is only
reported itself when that config is under `exemptPaths`. ISSUE-1010 needs `required: true`; a `.tool-versions` file
alone does not count as a mise config.
List the tool in `exemptPackages`, or the path in `exemptPaths` (for
example `examples/**` for fixtures), when the exception is intentional.

```toml
# ❌ before: mise.toml with no mise.lock committed (ISSUE-1001)
[tools]
terraform = "1.9.8"
```

**Fix.** Set `[settings] lockfile = true`, run `mise lock`, commit
`mise.lock`, and install with `mise install --locked` in CI.

**Remote runs.** Plumber lists the repository tree once (GitHub: one
`git/trees?recursive=1` request; GitLab: the recursive tree, 100 entries a
page), then reads the mise files in batched GraphQL queries of 50 files
(GitLab asks the sizes first, so a file over 2 MiB is never downloaded).
A file only a task include or a symlink reaches is read in a later batch,
up to 4 more. Two cases fall back to one request per file: a GitHub file
whose GraphQL text is truncated or not byte-exact (read over the contents
API), and a GitLab instance that does not answer the `blobs` query (older
than 13.11). An empty repository has no mise file.

**Not evaluated** when the mise files were not read for the run: a
repository too large to read remotely (a tree GitHub cannot list in full,
over 100,000 entries or 7 MB, or more than 5,000 files to fetch) leaves
the control not evaluated and the run degraded, and a checkout reads it
in full; in platform mode, a policy that turns mise on over a run that did
not read them. The control never passes on data it did not read. An enabled `mise` block with no check block and no
`required: true` reports the control as needing configuration.

**Config.** `mise` is a top-level key of `.plumber.yaml`, next to `gitlab`
and `github`, because it does not depend on the provider. When the block
is missing or sets `enabled: false`, Plumber reads no mise file and
reports nothing. `requireChecksums` is on unless set to `false`.
`trustedProvenance` defaults to every kind mise records (`slsa`,
`github-attestations`, `cosign`, `minisign`).

```yaml
version: "2.0"
gitlab:
  controls: ...
github:
  controls: ...
mise:
  enabled: true
  required: false     # true: a repository with no mise config is ISSUE-1010
  lockfile:
    enabled: true
    requireChecksums: true
    # requireProvenance: ["aqua:*"]
    # trustedProvenance: [slsa, github-attestations, cosign, minisign]
    # requiredPlatforms: [linux-x64, linux-arm64]
    # minimumLockfileVersion: 1
  exemptPackages: []
  exemptPaths: []     # globs: `*` within a directory, `**` across
```

---

## ISSUE-1011 and ISSUE-1012 — `mise-versions`

**Severity:** `high` • **Control:** `mise-en-place`, configured by the top-level `mise.versions` block

A tool request in a mise config matches a pattern of `forbiddenVersions`
(globs). The check reads the request as written in the config, where
people review it. With `latest`, the lockfile still pins a version, but
the next `mise lock --bump`, `mise upgrade` or regenerated lockfile moves
it with no change in `mise.toml`, so nobody reviews the new version.

| Code | Finding | Severity |
| :--- | :--- | :--- |
| ISSUE-1011 | A tool request matches a pattern of `forbiddenVersions` | high |
| ISSUE-1012 | A tool request cannot be read statically: a `{{ ... }}` template, an empty or unquoted version | high |

The check covers the same configs as the lockfile check, with or without
a lockfile. It fails closed: a request Plumber cannot read statically
can't be checked against `forbiddenVersions`, so it is ISSUE-1012, never
passed. A mise
config that cannot be parsed stops the run, as for the lockfile check. The
versions check alone reads no lockfile and no `.tool-versions`, so an
unreadable one does not stop it.
`exemptPackages` and `exemptPaths` apply as for the lockfile check.

```toml
# ❌ before: mise.toml
[tools]
terraform = "latest"
node = "lts"

# ✅ after
[tools]
terraform = "1.9.8"
node = "24.11.1"
```

**Fix.** Write an exact version, run `mise lock`, and commit both files.

**Config.** The list below is the `plumber:default` one. It does not catch
a bare major such as `node = "24"`, which mise resolves to the newest
`24.x` when it locks. It leaves out `ref:*` on purpose: a ref pinned to a
commit SHA cannot move. Add `"ref:*"` to forbid every git ref, branches
and tags included.

```yaml
mise:
  versions:
    enabled: true
    forbiddenVersions: [latest, lts, "lts/*", "lts-*", stable, nightly, beta, "branch:*", "path:*", system, "sub-*", "prefix:*"]
```

---

## ISSUE-1013 to ISSUE-1016 — `mise-sources`

**Control:** `mise-en-place`, configured by the top-level `mise.sources` block (off unless written)

Where mise fetches a tool from depends on the tool, the URL its lockfile
records, and any redirect the config sets. This check holds each of them
to a list kept outside the repository.

| Code | Finding | Severity |
| :--- | :--- | :--- |
| ISSUE-1013 | A tool matches no `trustedTools` pattern | high |
| ISSUE-1014 | A download URL locked in `mise.lock` matches no `trustedRegistries` pattern | high |
| ISSUE-1015 | A `[settings] url_replacements` target matches no `trustedReplacement` pattern | high |
| ISSUE-1016 | A trusted tool sets a URL option that matches no `trustedOptions` pattern | medium |

**ISSUE-1013.** `trustedTools` is matched against the tool's full mise
name. A tool key with a backend (`aqua:jqlang/jq`, `github:org/repo`) is
its own name. A shorthand (`terraform = "1.9.8"`) is resolved by mise's
registry, so Plumber takes the `backend` its `mise.lock` entry records.
A shorthand with no matching lock entry can't be traced to a backend, and
is never passed. When the lockfile check runs, it reports the missing
entry (ISSUE-1001 or ISSUE-1003), so ISSUE-1013 stays quiet and the gap
is reported once. With the lockfile check off, for a config that sets
`lockfile = false`, or for one whose lockfile is unknown (its root
config is exempt and unreadable), the tool is ISSUE-1013. A committed
`*.local.toml` is judged like any other config. `.tool-versions` is not
judged here: ISSUE-1009 covers it.

**ISSUE-1014.** Each platform entry of `mise.lock` records the `url`
`mise install --locked` downloads, so a change to `mise.lock` alone can
point a trusted tool at any host. Every recorded URL of a trusted tool
must match `trustedRegistries`. Leave the key out and the URLs are not
checked; `[]` trusts none.

**ISSUE-1015.** mise sends a download to its `url_replacements` target
first, while `mise.lock` keeps the original URL, so the lockfile alone
does not show it. A replacement set from the pipeline
(`MISE_URL_REPLACEMENTS`) is not read yet.

**ISSUE-1016** covers `api_url`, which points the github backend at
another host and turns off its attestation checks, `url` and
`platforms.<os-arch>.url`, which download that address instead of a
release asset, and the pypi/pipx options `registry_url`, `indexes`,
`pipx_args`, `uvx_args` and the index variables of `install_env`.
For `pipx_args` and `uvx_args`, every URL in the arguments is judged on
its own, whatever flag carries it (`--index-url`, `-i`, `--pip-args`,
...): an argument with no URL, such as `--include-deps`, is not
reported. The `install_env`
variables are pip's, uv's (`UV_INDEX`, `UV_DEFAULT_INDEX`,
`UV_EXTRA_INDEX_URL`, `UV_INDEX_URL`), Go's proxy and checksum database
ones, and npm's registry, scoped ones included.
`asset_pattern` is not reported: it picks an asset of the same release.
Mirror settings such as `go.download_mirror` or `node.mirror_url` are not
read. The locked URL (ISSUE-1014) covers binary backends only: a go,
npm, cargo or pip tool locks no URL.

A tool that is not trusted gets ISSUE-1013 alone: its URLs and options
are not judged.

```toml
# ❌ before: mise.toml
[settings.url_replacements]
"https://releases.hashicorp.com/" = "https://mirror.example.com/"   # ISSUE-1015

[tools]
"github:someone/tool" = "1.2.3"                                     # ISSUE-1013
"github:my-org/cli" = { version = "2.0.0", api_url = "https://ghe.example.com/api/v3" }  # ISSUE-1016
```

**Fix.** Install a trusted tool, drop the replacement or the option, or
add it to the matching list once you have reviewed it. `exemptPackages`
and `exemptPaths` apply as for the other mise checks. A mise file that
cannot be read stops the run.

**Config.** Off in `plumber:default`: write the block to turn it on.
Patterns are globs, matched case-insensitively.

```yaml
mise:
  sources:
    enabled: true
    trustedTools: ["core:*", "aqua:*", "github:my-org/*"]
    trustedRegistries: ["https://github.com/*", "https://nodejs.org/*"]
    trustedReplacement: []
    trustedOptions: ["https://ghe.example.com/*"]
```

---

## ISSUE-1017 — `mise-tasks-missing`

**Severity:** `medium` • **Control:** `mise-en-place`, configured by the top-level `mise.tasks` block (off unless written)

When CI runs `mise run <task>`, the tasks a project declares are the steps
that actually run. This check makes every mise project declare the tasks
the organization expects.

A mise project is a directory holding a mise config. Its tasks are the
ones `mise run` sees there:
- `[tasks.<name>]` tables of its configs
- TOML task files and executable files of its task directories
  (`mise-tasks/`, `.mise-tasks/`, `.mise/tasks/`, `.config/mise/tasks/`,
  `mise/tasks/`, or the paths in `task_config.includes`)
- the tasks of every parent directory's configs, which mise makes
  available in subdirectories

A file in a task directory counts only when it is executable, since mise
loads nothing else. File task names follow mise: `mise-tasks/db/migrate.sh`
is `db:migrate`, `mise-tasks/test/_default` is `test`. Include paths can use
`{{ config_root }}` and globs (`*` within a directory, `**` across).
Symlinks are followed only when they resolve inside the repository.

What `mise run` sees without `MISE_ENV` is what counts: the tasks and
includes of a `mise.<env>.toml` are left out, and `[settings]`
`task.disable_paths` and `task.skip` drop the tasks they name. Task files
are only read when this check is on; a TOML task file that cannot be
parsed then stops the run, like any other mise file.

`required` is a list of tasks. Each entry matches a task name or alias,
globs allowed (`lint:*`). One finding per project that misses any of
them, listing what it misses.

It fails closed: tasks from a remote include (`git::`, `oci::`, `zip::`), a
templated include, a path outside the repository, or an include too large
to read (over 20,000 files) never satisfy the requirement, and the finding
names those includes.

```text
 MED   ISSUE-1017  `svc/api/mise.toml` does not declare the required tasks: missing `test` and `scan`
```

**Fix.** Declare the missing tasks (`[tasks.test]` in `mise.toml`, or an
executable `mise-tasks/test`), or list the project's path in
`exemptPaths`.

**Config.** Off in `plumber:default`: write the block to turn it on.

```yaml
mise:
  tasks:
    required: [lint, test, scan]
```

---

## ISSUE-414 — `component-authorized-sources`

**Severity:** `high` • **Control:** `componentMustComeFromAuthorizedSources`

An `include: component:` reference is pulled from a source that isn't
trusted. Components run arbitrary code with the job's full context
(variables, secrets, `CI_JOB_TOKEN`) — the GitLab analogue of a
GitHub Actions "pwn request" — so an unvetted source is a direct
supply-chain entry point.

In the score, this finding joins the attack path that the include's
pinning finding (ISSUE-402 or ISSUE-404) anchors on the same component,
on every job the include shapes, and lifts that path's ceiling from
Medium to High; alone, it is an individual finding and reads High
whether or not the component is pinned. ISSUE-402 and ISSUE-404 report
the pin; this finding reports the source. This ceiling only ever lowers the
path from the tier its proven reach already gives it: a claim elsewhere
on the path that could not be settled (a secret Plumber could not list,
a write token whose source was never declared) stays unproven and never
raises or caps anything on its own.

A source is **trusted** when any of these hold:

- it matches an explicit `trustedComponents` allowlist pattern
  (wildcards supported, `$VAR`/`${VAR}` notation both accepted); the
  shipped allowlist carries Plumber's own component
  (`gitlab.com/getplumber/*`), the same way the image control trusts
  Plumber's own container image;
- `trustSameGroupComponents` (default `true`) and the component lives
  under the scanned project's own root namespace, on the same GitLab
  instance;
- `trustSameInstanceComponents` (default `true`) and the component is
  hosted on the scanned instance at all, regardless of namespace — a
  self-hosted instance is already inside the org's trust boundary the
  way gitlab.com, a multi-tenant SaaS host, is not. **This option is
  ignored on gitlab.com**: Plumber always turns it off there, even when
  `.plumber.yaml` sets it to `true`. Use `trustedComponents` or
  `trustGitlabOfficialComponents` to trust sources on gitlab.com.
- `trustGitlabOfficialComponents` (default `true`) and the component
  lives in one of GitLab's own curated namespaces on gitlab.com:
  `gitlab.com/components/*` or `gitlab.com/gitlab-org/*`. Only the
  literal `gitlab.com` host matches; a same-named namespace on a
  self-hosted instance is not covered.

```yaml
# ❌ before — component from an untrusted external namespace
include:
  - component: gitlab.com/attacker/evil-components/backdoor@1.0.0

build:
  script:
    - echo build
```

```yaml
# ✅ after — trusted: lives under the project's own namespace
include:
  - component: $CI_SERVER_FQDN/$CI_PROJECT_PATH/secret-detection@1.0.0

build:
  script:
    - echo build
```

**Config.**

```yaml
componentMustComeFromAuthorizedSources:
  enabled: true
  # Trust components under this project's own root namespace
  trustSameGroupComponents: true
  # Trust any component on the same GitLab instance, regardless of
  # namespace. Ignored on gitlab.com, where it is always off.
  trustSameInstanceComponents: true
  # Trust GitLab's official components on gitlab.com:
  # gitlab.com/components/* and gitlab.com/gitlab-org/*
  trustGitlabOfficialComponents: true
  # Additional trusted component source URLs and patterns (wildcards supported)
  trustedComponents:
    # Plumber's own CI/CD component ships trusted, like its container image
    - gitlab.com/getplumber/*
```

---

## ISSUE-415 — `function-authorized-sources`

**Severity:** `high` • **Control:** `functionMustComeFromAuthorizedSources`

A `run:` step function reference (`func:`, or the deprecated `step:`
alias) is pulled from a source that isn't trusted. Functions
(docs.gitlab.com/ci/functions) run arbitrary code with the job's full
context — the same supply-chain exposure as CI/CD components above.
Trust is evaluated identically regardless of which key form is used;
a deprecated reference form (`step:` instead of `func:`, or a
deprecated git-repository ref) is tracked separately as a terminal
stat, not as a violation of this rule.

In the score, this finding stands as an individual finding: no pinning
control exists yet for functions, so there is no attack path for it to
join. It reads High whether or not the function is pinned by an image
digest.

A reference is **trusted** when any of these hold:

- it matches an explicit `trustedFunctions` allowlist pattern
  (wildcards supported). The runner does not expand `$VAR` in a
  `func:` reference, so list literal hosts and paths;
- `trustSameGroupFunctions` (default `true`) and the function is
  hosted on the scanned GitLab instance, under the project's own
  root namespace. "Hosted on the instance" means its web host (git
  form) or its container registry host (OCI form). The registry host
  is the one the GitLab API reports for the project, never a CI/CD
  variable such as `CI_TEMPLATE_REGISTRY_HOST`, which the pipeline
  can redefine.

The structured forms are checked like their string equivalents:
`func: {git: {url, rev, dir, file}}` as `url/-/dir/file@rev`, and
`func: {oci: {registry, repository, tag}}` as `registry/repository:tag`. A `func:` value
Plumber cannot read is reported as untrusted, never skipped.

Local (relative/absolute filesystem path) function references are
same-repo and always out of scope, as are GitLab built-in functions
(`builtin://...`), which ship inside the runner. Hosts and namespaces
compare case-insensitively.

```yaml
# ❌ before — function from an untrusted external namespace
build:
  run:
    - name: say_hi
      func: registry.gitlab.com/attacker/evil/backdoor:1
```

```yaml
# ✅ after — trusted: lives under the project's own namespace
build:
  run:
    - name: say_hi
      func: registry.gitlab.com/my-group/my-project/echo:1
      inputs:
        message: "Hi Sally!"
```

**Config.**

```yaml
functionMustComeFromAuthorizedSources:
  enabled: true
  # Trust functions under this project's own root namespace
  trustSameGroupFunctions: true
  # Additional trusted function source URLs and patterns (wildcards
  # supported), e.g. registry.example.com/platform-team/*
  trustedFunctions: []
```

---

## ISSUE-511, ISSUE-512 — `runner-unauthorized`, `runner-unknowable`

**Severity:** `high` • **Control:** `jobsMustRunOnAuthorizedRunners` (opt-in, needs configuration)

The jobs the rule applies to must ask for an authorized runner. By default
those are the jobs that read secrets: the built-in `secrets_access`
capability (`plumber capabilities defaults` lists what reveals it). Set
`appliesTo.capabilities` to other capabilities (for example a
`code_signing` one you declare), or `appliesTo.allJobs: true` for every job.

A job passes when the runner it asks for satisfies at least one
`authorizedRunners` entry (every label of the entry matches a label the job
asks for, and `group` matches its runner group), asks for no
`forbiddenLabels` label, and, with `forbidGithubOrGitlabHostedRunners`,
cannot be picked up by a runner GitHub or GitLab.com operates. Patterns are
globs where only `*`, `?`, `[...]` and `\` are special, so `$`, `{` and `}`
are literal.

- **ISSUE-511** (`runner-unauthorized`): the runner satisfies no authorized
  entry, asks for a forbidden label, or is one GitHub or GitLab.com
  operates.
- **ISSUE-512** (`runner-unknowable`): an expression decides the answer. A
  pattern matches a label holding an expression only when it matches
  whatever the expression is worth, never on the expression's own text:
  `runs-on=*` covers `runs-on=${{ github.run_id }}`, `*corp*` does not
  cover `${{ vars.CORP_RUNNER }}`. A pattern that holds the expression
  itself (`runs-on=${{ github.run_id }}`, a GitLab `$RUNNER`) matches it
  as written. A label like `runs-on=${{ github.run_id }}` never turns into
  `ubuntu-latest`. The finding only fires when no entry is satisfied
  without guessing an expression's value, or an expression could hold a
  forbidden or hosted label.

One finding per job, and per matrix combination when the runner comes from
`${{ matrix.* }}` (the matrix is expanded). A capability named in
`appliesTo` that the effective capability list does not declare makes the
control "not evaluated", and `plumber config view` warns about it.

Limits: a label shows where a job is routed, not who owns the runner (a
maintainer can register a runner with any tag, a repository admin a
self-hosted runner with any label); a runner `group` is stronger.

On GitLab the runner is the job's `tags:`, its own or inherited from
`default:`. A tag holding a variable (`$VAR`, `${VAR}` or `%VAR%`) is an
expression; one reading a `parallel:matrix` variable (`tags: [$RUNNER]`) is judged once per runner the matrix asks for. A trigger job runs on no
runner and is not judged. On gitlab.com a job that names no tag can be picked up by
GitLab's hosted runners, and so can one whose tags are all `saas-*`; on a
self-managed instance the hosted rule never fires. CI/CD variables from
the project settings reach every job without any keyword in the YAML, so
scoping on `secrets_access` does not cover them: use `allJobs: true`.

```yaml
# ❌ reads a Vault secret on any runner that takes untagged jobs
deploy:
  secrets:
    DATABASE_PASSWORD:
      vault: production/db/password@ops
  script:
    - ./deploy.sh
```

**Fix.** Give the job the tags of an authorized runner (`tags: [corp,
linux]`), or set them once under `default:`.

**Config.**

```yaml
jobsMustRunOnAuthorizedRunners:
  enabled: true
  appliesTo:
    capabilities: [secrets_access]
  authorizedRunners:
    - labels: [corp, linux]
  forbiddenLabels: ["*-gpu"]
  forbidGithubOrGitlabHostedRunners: true
```

---

## ISSUE-510 — `tag-unprotected`

**Severity:** `critical` (`high` when no job runs on tag pipelines) • **Control:** `tagMustBeProtected`

Tags are in use but are not covered by a
[protected tag](https://docs.gitlab.com/user/project/protected_tags/), or
the protection lets Developers create them. Anyone allowed to push a tag
can then move a release or forge one, and a tag pipeline publishes it.

What must be covered depends on `namePatterns`:

- **Empty (the default):** all tags, through a protected tag `*`. A
  protected tag `v*` does not count. One finding, `tagPattern: "*"`.
  This is the recommended setup: one rule protects every tag.
- **A list of patterns:** each pattern on its own, one finding per
  pattern.

Nothing is checked until tags are in use: the project has a tag (one
matching the pattern, for a configured pattern), or a job runs on tag
pipelines. The finding is critical when a job runs on tag pipelines
(`only: [tags]`, or a `rules:` entry on `$CI_COMMIT_TAG`), high
otherwise. A protected tag blocks updates and deletions by itself;
creation counts as restricted when it is left to Maintainers (the
default), No one, or named users, groups or deploy keys.

```yaml
# ❌ before — tag pipeline publishes, v* tags are not protected
publish:
  rules:
    - if: $CI_COMMIT_TAG
  script:
    - ./publish.sh
```

**Fix.** Settings > Repository > Protected tags: protect `*` (or each
configured pattern) with **Allowed to create** set to Maintainers (or a
narrower set).

**Token.** `read_api`, to list protected tags and tags. Without it the
control reports "not evaluated", never a false positive. In platform
mode the control reads the snapshot's `tag_protection` lane instead of
asking GitLab; it is not evaluated when the platform predates the lane
(`lane_not_served`) or failed to collect it (`snapshot_lane_degraded`).

**Config.**

```yaml
tagMustBeProtected:
  enabled: true
  # Tag name patterns that must be protected, each on its own.
  # Empty (default): a protected tag `*` must cover every tag.
  namePatterns: []
  # Also require tag creation to be restricted
  requireCreationRestricted: true
```
