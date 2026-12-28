# Checks declare their needs and build their input

A check lists the data it reads, its needs, from a set its analyzer defines. The `gitlab` analyzer has `pipeline`,
`variables`, `project` (its path and hosts, which cost no request), `refs` and `scripts` (the shell scripts of the
repository that the jobs run), the `github` analyzer `workflows` and `imports`, and `mise`
`configs`, `lockfiles` and `tool_versions`. A need says whether an offline run can read it, and which paths of the repository it reads, if any. A
check marks each need as required, or optional when it copes without it: `gitlab.ci.image.forbidden_tags` reads
`pipeline` and, optionally, `variables`, since the policy leaves out an image whose variable stays unknown.

The process environment isn't a need: every run reads it, offline too, since it costs nothing and matters most when
Plumber runs in a pipeline. `analyze` reads it once, with the workspace, and each analyzer puts it on its document as
`Environment`, where a check's Go side reads the variables it uses. No check reads it yet; which variables a check may
trust is decided with that check.

A check is Go code and a policy, and the policy is the source of truth. The Go side sits in the analyzer's package for
its control, one file per check, such as `internal/analyzer/gitlab/control/ci/image/forbidden_tags.go`. It names the needs and changes the data, never deciding
anything: it picks the image each job runs with its file and line, resolves variables, splits each reference into
name, tag and digest, and folds names into a canonical form, on both sides: the repository of an image and the
patterns of `exempt_images`. An image it can't resolve stays in, marked `resolved: false`. The input holds that data,
and the check's settings under `config`.

The policy decides: which tags are forbidden, which repositories are exempt, that an exemption only covers a forbidden
tag, that an image with neither tag nor digest runs `latest`, which sources are trusted, and that an unresolved image
is left out. Policies stay grouped by analyzer, then control:
`policies/github/workflow/container/forbidden_tags/` and `policies/gitlab/ci/image/forbidden_tags/` each hold their `deny`
rules, codes and messages, so a reader sees all a forge raises in one file. The decisions both share, what is
forbidden, what is exempt and the tag an image runs, are written once in `policies/lib/container/`, and what a
group of required names misses in `policies/lib/required/`, so a fix can't reach one forge only. v0's library was hard to read because it did data work in Rego; this one only compares. Go
shares the data work, in `internal/analyzer/control/<control>`.

A check, its needs and the control that groups them live in `internal/check`. `internal/policy` only compiles and
evaluates Rego: the files a run clones and whether a need works offline aren't its business. Each check is evaluated on its own input, by the package its `Policy` names,
and all of them share one compiler.

The plan picks the analyzers and their checks, asks the workspace for the paths of their needs, and runs each analyzer
once. The analyzer reads the needs of its checks, each once and in parallel, builds one document, and evaluates each
check on it. A read that depends on another stays inside one need: the `pipeline` need reads the lint result, then
the includes it lists.

The workspace holds the files a run reads: the working directory offline, or a sparse clone at the commit of a remote
run. The provider is the API: it resolves the ref to a commit, holds the token and an authenticated client, and gives
the workspace what the clone needs. The reads are in the analyzer, as functions of its needs.
`internal/provider/gitlab` gives a `Session`, and `internal/analyzer/gitlab` reads the lint result, the files, the
includes and the variables through it.

Capabilities and runner labels are globs that a policy matches, and Go gives it each one with its regular expression,
which `mvdan.cc/sh/v3/pattern` writes and `regex.match` compares. `glob.match` would read them differently from the
old CLI: it takes `{a,b}` as alternatives, so `${RUNNER_TAG}` doesn't match itself, and it refuses `[a-cx-z]`. Go also
gives what a tag or a pattern is made of, such as the fixed text around a variable, and the policy decides whether a
tag matches, could match or doesn't. Inside `[...]`, Go first escapes the characters that the old CLI reads as
plain and the library doesn't, such as `\` and a leading `-`, and drops a backwards range such as `z-a`, which matches
nothing. `pkg/config` refuses a pattern the library can't translate, such as a class with only backwards ranges.

The forbidden versions of GitLab includes stay with `glob.match`, since the old CLI matched them with it: `{main,master}`
there means main or master. Each kind of pattern is read the way the old CLI read it.

Go still splits a job's scripts into lines by hand, as the old CLI does, and adds what the shell parser of the same
module, `mvdan.cc/sh/v3/syntax`, finds: the commands, the scripts they run and the images of `docker run`. The split
alone misses a script run inside `if`, after `!` or in `$(...)`, and a command split over lines with `\`. The parser
alone misses what runs where it can't see, such as a heredoc sent to `ssh` or `docker exec`, and a pattern written
across a pipe. So it adds to the split and doesn't replace it, and the text of a heredoc that only writes a file still
counts, as before. A script the parser refuses, such as PowerShell or one with a `$[[ inputs.x ]]` expression, gets the
split alone.

A required need that can't be read leaves its checks out, and the other checks run:

- offline, the plan leaves out a check with a required need that only the provider gives, and logs it. A check it
  keeps runs without its optional needs that only the provider gives: the analyzer reads the workspace alone and
  sends no request. When that makes a setting of the check useless, the check says so with `WarnsOffline`, and the
  analyzer logs it;
- online, a read that fails logs a warning that names the checks it leaves out. They go in the "not run" list, and
  the run exits 3.

An optional need that can't be read logs a warning, and the check runs without it. A connection that fails is not a
need: when the analyzer can't open the provider's session, the run fails.

The first version had a `Settings` flag on each control and a `Paths()` method on each analyzer. `analyze` asked the
provider for the files of every analyzer, and the GitLab provider read the whole resolved pipeline, variables
included, whatever the controls. A run of `functions` alone still listed the CI/CD variables of every group. Each new
read would have meant another provider method and another interface in the analyzer, such as `pipelineReader`.

The second version put the needs on the controls, and evaluated one document per analyzer in one query of
`data.plumber.deny`, through a `plumber.rego` that called the policy of each check. Each policy then did its own data
work on the whole document: `lib/images` parsed references and folded Docker Hub names, and each policy picked the
images of the jobs. v0's policies grew that way until they were hard to read. With the data shaped in Go, a reader
opens one Go function and one short policy and sees what a check reads and what makes it fail, and the data work has
Go tests. A later draft moved the matching of the settings into Go too, leaving the policy two booleans; the rule then
lived in Go, and the policy no longer said why a finding is raised.

A remote and an offline version of each policy would have repeated the same Rego, since a check already copes with a
missing optional need. What Rego can't tell apart is an empty answer from a missing one: with no protections read, a
protection policy would find nothing and the run would look clean. A required need covers that case.

This has costs:

- Each check has Go code beside its policy, with a type for its input.
- Each check is one evaluation. The compiler is shared, so each costs only its query.
- A need that fails online is a warning, not an error, so a run can exit 0 with a check left out until step 9.
- The GitLab reads moved from `internal/provider/gitlab` to `internal/analyzer/gitlab`, and their tests run the real
  provider against an `httptest` server.
