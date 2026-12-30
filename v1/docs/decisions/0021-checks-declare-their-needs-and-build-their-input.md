# Checks declare their needs and build their input

A check lists the data it reads, its needs, from a set its analyzer defines in its `need` package. For example, the
`gitlab` analyzer has `pipeline`, `variables` and `project` (its path and hosts, which cost no request), the `github`
analyzer has `workflows`, `imports` and `advisories`, and `mise` has `configs`, `lockfiles` and `tasks`. A need says
whether an offline run can read it, and which paths of the repository it reads, if any. A check marks each need as
required, or optional when it copes without it: `gitlab.ci.image.authorized_sources` reads `pipeline` and, optionally,
`variables`, since the policy leaves out an image whose variable stays unknown.

The process environment isn't a need: every run reads it, offline too, since it costs nothing and matters most when
Plumber runs in a pipeline. `analyze` reads it once and gives it to every analyzer. Offline, the `gitlab` and `github`
analyzers learn the project or the repository from it. They also put it on their document as `Environment`, but no check
reads that field.

A check is Go code and a policy, and the policy is the source of truth. The Go side sits in the analyzer's package for
its control, one file per check, such as `internal/analyzer/gitlab/ci/image/forbidden_tags.go`. It names the needs and changes the data, never deciding
anything: it picks the image each job runs with its file and line, resolves variables, splits each reference into
name, tag and digest, and folds names into a canonical form, on both sides: the repository of an image and the
patterns of `exempt_images`. An image it can't resolve stays in, marked `resolved: false`. The input holds that data,
and the check's settings under `config`.

The policy decides: which tags are forbidden, which repositories are exempt, that an exemption only covers a forbidden
tag, that an image with neither tag nor digest runs `latest`, which sources are trusted, and that an unresolved image is
left out. Policies stay grouped by analyzer, then control: `policies/github/workflow/container/forbidden_tags/` and
`policies/gitlab/ci/image/forbidden_tags/` each hold their `deny` rules, codes and messages, so a reader sees all a
forge raises in one file. The decisions that several policies share are written once in `policies/lib/`, so a fix can't
reach one forge only: `lib/container/` says what is forbidden, what is exempt and the tag an image runs, and
`lib/required/` what a group of required names misses. What the checks share with the attack paths is in
`lib/commands/`, `lib/urls/`, `lib/github/` and `lib/gitlab/`. Most of the library only compares. `lib/scripts/`, which
finds the downloads in the text of a script, `lib/github/`, which follows the files that a step downloads, and
`lib/attack/mise/`, which reads the tools that a mise command names, are the exceptions. Go shares the data work, in
`internal/analyzer/shared`.

A check, its needs and the control that groups them live in `internal/check`. `internal/policy` only compiles and
evaluates Rego: the files a run clones and whether a need works offline aren't its business. Each check is evaluated on its own input, by the package its `Policy` names,
and all of them share one compiler.

The plan picks the analyzers and their checks, asks the workspace for the paths of their needs, and runs each analyzer
once. The analyzer reads the needs of its checks, each once and in parallel, builds one document, and evaluates each
check on it. Needs that depend on the same read share it: `refs`, `versions` and `scripts` wait for the read of
`pipeline`, which runs once.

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
nothing. `internal/config` refuses a pattern the library can't translate, such as a class with only backwards ranges.

The forbidden versions of GitLab includes stay with `glob.match`, since the old CLI matched them with it: `{main,master}`
there means main or master. Each kind of pattern is read the way the old CLI read it.

For the `authorized_runners` checks, Go splits a job's scripts into lines by hand, as the old CLI does, and adds what
the shell parser of the same module, `mvdan.cc/sh/v3/syntax`, finds: the commands, the scripts they run and the images
of `docker run`. The split alone misses a script run inside `if`, after `!` or in `$(...)`, and a command split over
lines with `\`. The parser alone misses what runs where it can't see, such as a heredoc sent to `ssh` or `docker exec`,
and a pattern written across a pipe. So it adds to the split and doesn't replace it, and the text of a heredoc that only
writes a file still counts. A script the parser refuses, such as PowerShell or one with a `$[[ inputs.x ]]` expression,
gets the split alone. The attack paths use the parser alone, and a script it can't read is a doubt.

A required need that can't be read leaves its checks out, and the other checks run:

- offline, the plan leaves out a check with a required need that only the provider gives, and logs it. A check it keeps
  runs without its optional needs that only the provider gives: the analyzer reads the workspace alone and sends no
  request. When that makes a setting of the check useless, the check says so with `WarnsOffline`, and the plan logs it;
- online, a read that fails logs a warning that names the checks it leaves out. They go in the "not run" list, and the
  run exits 3.

An optional need that can't be read logs a warning, and the check runs without it. A connection that fails is not a
need: when the analyzer can't open the provider's session, the run fails.

Needs are on the checks, not on the analyzers or the controls, so a run of one control reads only what that control
uses. A provider that returned everything would list the CI/CD variables of every group for a run that doesn't look at
them.

The input is shaped in Go, so a reader opens one Go function and one short policy and sees what a check reads and what
makes it fail, and the data work has Go tests. The policies of the old CLI work on the whole document, and they grew
until they were hard to read. The settings are matched in the policy, not in Go, because the policy has to say why a
finding is raised.

A remote and an offline version of each policy would have repeated the same Rego, since a check already copes with a
missing optional need. What Rego can't tell apart is an empty answer from a missing one: with no protections read, a
protection policy would find nothing and the run would look clean. A required need covers that case.

This has costs:

- Each check has Go code beside its policy, with a type for its input.
- Each check is one evaluation. The compiler is shared, so each costs only its query.
- A required need that fails online doesn't stop the run. The run lists the checks it left out and exits 3.
- The reads of an analyzer are tested with the real provider against an `httptest` server.
