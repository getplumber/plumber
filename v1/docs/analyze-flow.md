# The `analyze` flow

How `plumber analyze` works. Platform mode, the MR comment, the badge, the score push and the report formats other than
text and JSON aren't built yet.

A run has five phases before the evaluation:

1. Preflight: the repository can be read, and the ref exists. `analyze --offline` skips it.
2. Source: the files of the working directory, or of a remote repository at one commit.
3. Static analysis: each analyzer checks its own files, such as the workflows, `.gitlab-ci.yml` or the mise files.
4. Resolve: the imported actions, reusable workflows, includes and components, as deep as they go.
5. Settings: the project settings, such as branch protection, read when an enabled check needs them.

## Overview

```mermaid
sequenceDiagram
    autonumber
    actor U as User or CI
    participant A as cli/analyze
    participant C as config/loader
    participant L as plan
    participant W as workspace
    participant P as provider/github or gitlab
    participant Z as analyzers
    participant K as policy
    participant S as score
    participant O as output

    U->>A: plumber analyze [target] [flags]
    A->>C: Load(.plumber.yaml), with the flags bound
    C-->>A: config or validation error
    A->>L: New(analyzers, workspace, provider)
    A->>L: Run()
    L->>W: Files(the paths of the needs)
    W->>P: Remote()
    P-->>W: the resolved commit and the token, or what is missing
    W-->>L: the files at that commit
    loop each analyzer
        L->>Z: Run(input, controls)
        Z->>P: Session(), then a read for each need
        loop each check
            Z->>K: Eval(its policy, its input)
            K-->>Z: findings
        end
        Z-->>L: findings, and how to find its paths
    end
    L->>Z: find the paths, with the findings of every analyzer
    Z->>K: Paths(each path policy, its input)
    L->>S: SetSeverities and Of(findings, paths)
    L-->>A: report
    A->>O: Write(report)
    A-->>U: exit 0, 1, 2 or 3
```

## Inputs, configuration and preflight

The options, where each lives and which one wins are in [feature-inventory.md](feature-inventory.md#analyze-flags).
The target, the ref and the checks below run on the merged values, and every error is a usage error that exits 2
before any request.

One command analyzes a repository: `analyze [target]`. A target is read in this order:

1. An `https://`, `http://` or `ssh://` URL names its host.
2. A git remote, `user@host:path` or `host:path` where the host has a dot, names its host.
3. Anything else is a path on github.com or gitlab.com, after the provider: `owner/repo`, or `group/subgroup/project`.
   A GitLab group with a dot in its name stays a path. A path whose first segment is github.com, gitlab.com, a `*.ghe.com` host, a `www.`
   host, or has a port or a user, is an error that gives the URL to write.

A query, a fragment, the user and the password are dropped, so an error never shows a token. A browser URL with a
path after the project is refused.

Without a target, the `git` binary finds the clone from the working directory or one of its parents, linked worktrees
included. The target is the `origin` remote, and the ref is `HEAD`. Without git installed, a target is required.
The run reads that commit from the provider, not the files on disk, and exits 2 when the commit isn't pushed. Every
remote run logs the repository and the commit it analyzes.

The provider is found in this order, and the run exits 2 when none of them settles it:

1. A host that is github.com, ends in `.ghe.com` or is gitlab.com names its provider. A `--provider` that contradicts
   it is an error: `analyze --provider gitlab https://github.com/o/r` exits 2.
2. `--provider github` or `--provider gitlab`. There is no environment variable for it
   ([ADR 0003](decisions/0003-tokens-come-from-the-environment.md)).
3. Another host with `github` or `gitlab` in its name, but not both, such as `gitlab.example.com`.
4. A `.plumber.yaml` with a `github` block or a `gitlab` block, but not both.

A path target such as `owner/repo` has no host, so it needs `--provider` or the configuration file. Any host is
trusted. The API base follows the host:

| Host | Provider | API |
|---|---|---|
| `github.com` | GitHub | `https://api.github.com` |
| `*.ghe.com` | GitHub Enterprise Cloud with data residency | `https://api.<host>` |
| another GitHub host | GitHub Enterprise Server | `https://<host>/api/v3` |
| any GitLab host | GitLab | `https://<host>/api/v4` |

The API is always called over https: an `http://` target only names the host, and a port in it is kept. A default port
(443, or 80 for `http://`) and an ssh port are dropped.

The token is `GITHUB_TOKEN`, then `GH_TOKEN`, on every GitHub host, and `GITLAB_TOKEN` on every GitLab host. v0's
`GH_ENTERPRISE_TOKEN` and the `gh auth login` credential aren't read.

`--ref` takes a branch, a tag or a commit SHA. Empty means the repository's default branch, or `HEAD` without a target.
The preflight resolves it to a commit once (`GET /repos/{o}/{r}/commits/{ref}` on GitHub,
`GET /projects/:id/repository/commits/:ref` on GitLab), so an annotated tag gives the commit it points to. The providers
read that commit.

Usage errors, besides a malformed target and a provider that can't be settled:

- an unknown name in `--controls` or `--skip-controls`, a check given as a control, or both flags together;
- a name in `--controls` that no analyzer of the run has, such as `gitlab.ci.image` on a GitHub repository;
- a name in `--controls` whose controls are all turned off in the configuration;
- `--findings` with `-o -`;
- a `min_score` that is neither a whole number from 0 to 100 nor a letter from A to E.

Preflight checks only what the options need, with cheap API calls, and exits 2 naming what is missing:

- a token is set, on a GitHub host other than github.com;
- the repository can be read, with the token, or without one when it is public;
- the ref exists.

On github.com and GitLab, a run without a token starts with a warning that names the variable to export, and its error
about a repository it can't read says that it may be private. It lists what isn't public with the reason "needs a token".

On github.com:

- GraphQL refuses a request without a token, so the run reads the imports as it does for an organization that refuses the
  token ([ADR 0022](decisions/0022-github-imports-are-read-level-by-level.md)), and the advisories and the
  [settings](#settings) with the REST API;
- a branch protection rule isn't public, only the fact that there is one. When a branch to check has one, the check of
  the branches is "not run". Rulesets are public. A run reads 10 branches at most.

On GitLab, what isn't shown is:

- the CI/CD variables, and the settings that only a member or a signed-in user can read: the protected tags, the
  approvals, the merge settings, the cache settings and the members. The run sends no request for them;
- the resolved pipeline, which GitLab.com gives without a token for some projects only. The run then reads the CI file
  and its `include:local` files. When another include is left, the checks that
  need all of them are "not run". A pipeline that GitLab finds invalid is listed too, because it can include a private
  file;
- on a self-managed GitLab, the address of the container registry, which is then a guess.

GitLab's REST API also hides the path of the CI file, so the run reads it with GraphQL.

Without a token, github.com and GitLab.com each allow 60 requests an hour from one address. A GitLab run sends about 15
to 30, and more with many includes. A GitHub run sends one for each repository it imports from, and about 10 more. Once
the limit is reached, the reads that are left are listed with the reason "rate limit reached". When it is reached before
the repository or the CI file of GitLab is read, the run stops with exit code 2.

The rights that the settings need aren't a preflight check: see [Settings](#settings). An offline run needs no
token and no network.

## Analyzers

A run executes a list of analyzers ([ADR 0017](decisions/0017-analyze-runs-analyzers.md)):

| Analyzer | Files | Runs |
|---|---|---|
| `github` | the files of `.github/workflows/`, with `actions.lock`, the actions and reusable workflows they import, the repository's own actions, and the source of the action at its root | on GitHub, or offline when `.github/workflows/`, `action.yml` or `action.yaml` exists |
| `gitlab` | the resolved pipeline; offline, `.gitlab-ci.yml` (or `--ci-file`) and its `include:local` files | on GitLab, or offline when its CI file exists |
| `mise` | `mise.toml` and the other mise configs, in any folder | on both providers, and offline, when a check of the `mise` block is on |

Each analyzer is built from its block of the configuration, which has its name, and declares its forge, the files that
mark it offline, its own flags, such as `--ci-file` for `gitlab`, and its controls. Each check lists the data it reads,
from the files, the imports or the settings. The plan picks the analyzers of the run from those declarations
([ADR 0020](decisions/0020-analyzers-declare-the-plan-chooses.md)).

`--controls` and `--skip-controls` take the path of a control in `.plumber.yaml`, such as `gitlab.ci.variables`, or of a
group, such as `gitlab.ci`. A shorter name, such as `variables`, is an error that lists the valid ones. When `--controls` or `--skip-controls` leave no control to run, the run exits 2. When the
configuration turns every control off, the run warns, reads no file and exits 0 with an empty report. Each finding carries the analyzer that raised it, and
the findings of all the analyzers are merged into one report and one score.

`analyze --offline` reads the working directory, or the root of the git clone it is in, uncommitted edits included.
Without git, or outside a clone, it reads the working directory. Each analyzer whose files are there runs, whatever the
provider. `mise` is off by default and names no file: it runs as soon as one of its checks is on, so that a repository
with no mise config raises `MISE-CONFIG-1`. A run with nothing to analyze is an error that exits 2 and names each
analyzer with its first file, or says that no check is turned on for `mise`. It needs no token, sends no request and
skips the preflight, so imports and settings aren't read: a check that needs what only the provider gives doesn't run.
The plan logs these checks, and each analyzer logs the imports it didn't read. A target, `--ref` or `--provider` with
`--offline` is a usage error. The run exits 0 or 1 like any other: the offline run was asked for, so it isn't degraded.
On GitLab, an offline run reads `.gitlab-ci.yml`, or the file `--ci-file` or the `gitlab.ci.file` key names, and the
`include:local` files it reaches. `*` and `**` match as on GitLab, except that they also find files git ignores. They
skip nested clones. When the pipeline has other includes (another project, a template, a component or a URL), one
warning counts them. It knows the project only from the variables GitLab CI sets: `CI_SERVER_FQDN` for the host,
`CI_PROJECT_PATH`, `CI_REGISTRY` and `CI_DEFAULT_BRANCH`. A check that needs one that isn't set says so once. On GitHub,
it knows the repository from `GITHUB_REPOSITORY` and its host from `GITHUB_SERVER_URL`, which GitHub Actions sets.
`--ci-file` without `--offline` is a usage error, and the key is ignored, since a remote run reads the CI file the
project names.

## Source and static analysis

A remote repository is read at one commit through a sparse partial clone with the `git` binary
([ADR 0018](decisions/0018-read-a-remote-repository-through-a-sparse-clone.md)): the clone fetches the commit with no
blob, and checks out only the paths that the run's checks need. The token goes to git in an HTTP header, never in the
URL. The provider's API resolves the ref, and the analyzers read the imports and the settings through it. A project
referenced many times at the same ref is read once per run. On GitLab, the `gitlab` analyzer reads its files through the
API, so a run that has no other analyzer makes no clone.

Each analyzer expands its own document (GitLab's `extends`, `default`, `!reference` and anchors, GitHub's matrix
images), keeps the file and line of every node, and records the imports for the resolve phase. A node whose shape is
wrong gives a warning and is left out ([ADR 0005](decisions/0005-leave-out-what-the-model-cannot-read.md)). On GitLab there
is no separate static step: see the next section.

The `mise` analyzer reads the mise configs of every folder, and follows a symlink inside the repository. It leaves out
`node_modules`, `vendor`, nested clones and the hidden folders that mise doesn't read. A `*.local.toml` that git doesn't
track is someone's own file, so it isn't read. A config or a mise folder that can't be read, isn't valid TOML or is
larger than 2 MiB is a failed read: the run lists it, keeps its other findings and exits 3, unless `mise.exempt_paths`
covers it.

`mise.lockfile` pairs each config with the lockfile mise writes for it, by mise's own rules: `mise.lock` beside the
config, `mise.<env>.lock` for the config of one environment, or a shared one at the root when a root config sets
`[monorepo] lockfile = true`. The tools of a config aren't judged when its lockfile can't be read, nor when a config
that could move that lockfile or turn it off can't be. Only a lockfile that git tracks counts, since the clone of a CI
job has no other. A lockfile that a checked config uses is reported as a failed read even if `mise.exempt_paths` covers
it. A finding points at the tool in the config, or at its entry in the lockfile.

`mise.versions` and `mise.sources` read what a config asks for, committed local configs included. A tool must be
trusted under its key when the key names a backend (`aqua:jqlang/jq`), and under each backend its lock entry records,
since mise installs from those. `mise.sources.registries` and `mise.sources.options` leave out the tools that
`mise.sources.tools` reports, and check every tool when it is off. A short name that nothing records can't be trusted, so it raises `MISE-SOURCES-1`, unless
`mise.lockfile` reports the missing lockfile or entry in the same run or the run lists the file that would tell as unread. A mise file with
a key longer than 1 KiB counts as unreadable.

`mise.tasks` compares the required tasks with what `mise run` offers in each project, a folder with a mise config: the
`[tasks]` tables, the TOML task files and the executable files of its task folders, and those of every parent folder, even one without a config. The
task folders are the ones `task_config.includes` lists, or mise's usual ones, such as `mise-tasks`.
`task_config.excludes`, `task_config.cascade`, `task.skip` and `task.disable_paths` apply as in mise. The tasks of a
`mise.<env>.toml` don't count, since mise loads it only on request. An include that is remote, is a template or leaves
the repository can't meet a requirement, and the finding names it. So does one past 20,000 files or tasks in the
run. A project isn't judged when its config, or a parent's, can't be read. An exclude that can't be resolved could cover
any task, so no task of the includes counts then.

## Resolve

A run resolves every level. It lists each import that the token can't read, or that no longer exists, and exits 3.

On GitHub, actions and reusable workflows are read level by level, until nothing is left
([ADR 0022](decisions/0022-github-imports-are-read-level-by-level.md)). The repository's own actions come from the
clone. The others come from GraphQL queries of up to 50 imports each, with one aliased field per import, and a second
one when a check asks for its advisories. Each import is read once per run, and a cycle stops. Past 100 nested imports,
the rest isn't read and the run is degraded. A finding in an import points at the imported file, a relative path for an
own action and a URL for the others, and its message names the chain from the workflow. Offline, own actions are read,
and one warning counts the other imports.

When an organization on github.com refuses the token, as `aquasecurity` does on GitHub-hosted runners, its public
repositories are read without it. A private one is a failed read.

The same queries ask what the checks need to know about each import: whether its repository is archived and how many
stars it has, what its ref names, and its security advisories. An action that has advisories takes more queries: one for
the categories of the advisories and, when it is pinned to a commit SHA, others to find the release tag that points at
it. A query that GitHub doesn't finish is sent again in halves.

The source of an action takes one REST request for each script or `Dockerfile` it has, sent after the imports are read.
Only the commands found in it are kept.

Some checks follow a value to where it comes from, through step outputs, job outputs, `env` and the variables of a
script: the `ref` of a checkout, an expression in a script, or what a script writes to `$GITHUB_ENV` or `$GITHUB_PATH`.
They do it within limits that keep a crafted workflow from using up the memory, such as 256 results for one value and
64 KB for one script. A value that reaches a limit is checked on what was found so far, listed with the reads that
failed, and the run exits 3.

On GitLab, the server merges the includes ([ADR 0019](decisions/0019-gitlab-reads-the-resolved-pipeline.md)).
`GET /projects/:id/ci/lint` at the analyzed commit returns the resolved pipeline and its list of includes, with read
access only. The run then reads each included file once, in parallel, to know which file defines each job: a finding
on a job from an include points at that file, a relative path for the project's own files and a URL for the others.
Images are expanded with the YAML variables and the CI/CD variables the token can read, from the project and its
ancestor groups. When the lint call fails, the run reads the CI file and its `include:local` files through the API,
with the offline warning. That fallback is a failed read when the lint call fails, or when GitLab finds the pipeline
invalid because of an include that is missing or that the token can't read. For any other invalid pipeline, it isn't.
A CI file kept in another project or at a URL is read there. The lint API doesn't resolve it, so this is a failed read
too. So are an included file the run can't read, a script that exists but can't be read, a failed ref or version
lookup, and a CI/CD variable list that fails for another reason than a missing right: the run lists them and exits 3.

At `--log-level debug`, a run logs how many API requests it sent to the forge, and each request that
the forge throttled, answered with a server error or didn't answer.

## Settings

There is no `--sanity` switch. A run reads the settings that git doesn't carry whenever an enabled check needs them:

- GitHub: branch and tag protection, rulesets, environments and their protection rules, and which workflows are
  disabled.
- GitLab: protected branches and tags, merge request approval rules and settings, project settings and members, CI/CD
  variables, and the security policy project.

When the token lacks the right for a read, or the call fails, each check that needed it is "not run". The run goes on
and ends with exit 3 (degraded), even when it has findings. A "not run" check doesn't change the score. The report
ends with the checks that didn't run, then the reads that failed:

```
degraded: 2 checks not run, 1 read failed
  gitlab.project.variables.masked     missing right
  gitlab.project.variables.protected  missing right
  the script ci/deploy.sh             permission denied
```

The reason is "missing right" for a refused call or a role too low for the read, "rate limit reached", "not found, or
the token can't read it" on GitHub, "call failed (502)" for another HTTP status, and the error itself otherwise. An
offline run reads no setting: its settings checks are in the offline "not run" line, and its exit code doesn't change.
Once `plumber doctor` exists, the list ends with a line that points at it.

`plumber doctor` comes after v1 ships. It takes the same target, `--provider` and `.plumber.yaml` as `analyze` and
checks the whole setup, one line per item:

1. the configuration loads and is valid;
2. a token is set for the host;
3. the token can read the repository;
4. for each enabled check that reads settings, the token can make those reads. If not, the line names the missing right
   and the `enabled: false` key that turns the check off.

It exits 0 when all is ok, 2 when `analyze` would fail, and 3 when only some checks couldn't run.

The environments and the state of the workflows are read only when a stranger can start a workflow of the repository.
Only the attack paths use them, so a failed read stops no check: the run warns, and an environment counts as one that
may ask for an approval.

## Evaluation, score and outputs

The `--controls` and `--skip-controls` flags filter the list of controls, and each check is one evaluation
([Policies](architecture.md#policies)). A check that needs a setting says "not run" when the run couldn't read it. An
import that can't be read is a failed read: the check runs on the others, and the run exits 3. Go adds the control, the
analyzer and the severity to each finding after the evaluation.

Then the attack paths give the letter of the Plumber Score, its points and the severity of each finding
([ADR 0024](decisions/0024-the-score-comes-from-the-attack-paths.md)). A run below the minimum
of [`min_score`](config-reference.md) exits 1, and the report says how to accept its score. A run where no check ran has
no score, and exits 0 unless it is degraded.

The text report goes to stdout and holds everything about the result, so stderr only has the messages of the run. With
`-o -`, stdout has the JSON alone, and the score and what is degraded go to stderr. The text report shows the source
line of each step and finding, read from the files of the workspace. An imported file isn't among them, and neither is a
CI file that a remote GitLab run reads through the API, so their lines are numbers only.

Each analyzer lists the checks that start its paths, and the report warns when one of them is off
([what users read](understand-the-score.md#what-the-score-doesnt-know)). For mise, the run asks the path policies whether
a tool named `*`, which stands for any tool, would give a path. An offline run doesn't name a check that needs the
provider, nor any GitLab check, since a GitLab path needs the CI/CD variables of the settings. The warning changes
neither the score nor the exit code.

## Exit code

A degraded run exits 3, whatever its score. Otherwise a score below the minimum exits 1. An error exits 2. A degraded
run still writes every output. A run stopped with Ctrl-C prints `interrupted`, writes no report and exits 2.
