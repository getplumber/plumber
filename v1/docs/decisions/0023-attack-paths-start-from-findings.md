# Attack paths start from findings

An attack path needs a link: the step where an attacker's code or text gets into a job. A check already finds that
step, such as `workflow.run.script_injection` for a title pasted into a script. So an analyzer runs its checks first,
and looks for the paths that go through what they found. The path carries the code, file and line of the finding, so a
report can say which finding to fix to break it.

This keeps one decision in one place: what counts as a stranger's text is decided by the policy of the check. It also
means that a control turned off gives no path, so what isn't checked never changes the score. The other way,
looking for paths on their own, would decide the same thing twice, and could show a path with nothing to fix.

The policy of a check gives the fields it found as `refs`. They stay out of the report: a path needs them to know which
event carries the text, so `github.event` printed whole becomes the fields that hold one on the events of the file. It
also gives the conditions that the text needs to reach the script, such as those of an earlier step, because they
protect the path too.

A text can also come through the input of an action or of a called workflow, and `inputs` as a whole holds the text of
each one. The finding stays in the file that puts it in a script, since that is the line to fix, and names the step that
sends it. The policy gives each reference with these steps, as `texts`. Only a job that goes through them gets a path:
another job can call the same action with a fixed text. When a file has so many callers that v1 no longer keeps track of
each one, every job that runs the file counts, and so does a call whose inputs skip the step.

Go gathers the facts, in the `attack` package of the `github` and `gitlab` analyzers. On GitHub, `document` gives the
runs of each job, and `stranger` says what a stranger can start. Go lists each job with the code it runs, its own steps,
those of its actions, and the jobs of a called workflow, with the secrets and the permissions they really get. It also
says which events a condition excludes, when the condition is false for a stranger. The policy decides, in
`policies/<analyzer>/attack/`: which event a stranger can start, what counts as a barrier, what is worth reaching, and
the letter. The letter is the same rule for every forge, in `policies/lib/attack/`. What the paths share with the
checks, such as which command runs the repository's files, is in `policies/lib/commands/`, `lib/urls/`, `lib/github/`
and `lib/gitlab/`. A check never reads `lib/attack/`.

A condition is read once for each event, because its fields depend on it: `github.event.pull_request` is empty when an
issue starts the run. A `workflow_run` is read once for each event of the workflow it follows. After a pull request, a
stranger controls its branch and its title. After an issue, only the title.

A condition that only might stop a stranger is a doubt, and a doubt gives a D: a label, the name of the author, or an
earlier step whose name says that it checks access. A condition that says nothing about who starts the job, such as a
word in a comment, stops nobody.

A fact that isn't known adds nothing. Without `permissions:`, the token's rights depend on a setting that v1 doesn't
read, so they aren't a goal. A fork's `pull_request` run has no secret and a read-only token, so it reaches nothing.

A job also waits for the jobs it needs, and for those of the workflow that calls it: their conditions and environments
count as its own. When the job's `if` has `always()` or `failure()`, v1 evaluates it as if the needed job had failed,
then as if it had been skipped: a gate counts when the job wouldn't run. The rules of the environments and the state of
the workflows come from the provider. They are optional needs of the checks that find a stranger's text or code. The
checks of dependencies don't ask for them, so a run with only these doesn't know that a workflow is disabled. An
environment that isn't read is a doubt, one without a reviewer stops nobody, and a disabled workflow starts nothing.

Since June 2026, `actions/checkout` refuses a fork's code in a `pull_request_target` or `workflow_run` run, unless the
step sets `allow-unsafe-pr-checkout`. GitHub moved the tags `v2` to `v7` to versions that refuse. The `action.yml` of
the version says so, since it has the input, and v1 already reads that file: there is no list of versions to keep. A
checkout that refuses gives no path, because it stops every stranger. The finding stays.

Downloading code isn't running it. Go reads the commands of each later step with a shell parser, and the policy looks
for one that runs the repository's files, such as a build, a test or a local action. A step it doesn't know is a doubt,
and so is a script that the parser can't read. A later checkout of the repository's own code in the same folder replaces
the stranger's, so the steps after it are safe.

The steps of a `parallel` group run at the same time, and so does a `background` step until the job waits for it or
cancels it. Any of them can finish last, so each counts as coming after the others. A checkout of the repository's own
code makes a step safe only when it starts after the stranger's checkout ends, and ends before that step starts. A
checkout that the job cancels replaces nothing. When an action runs beside other steps, so does each of its own steps, but
these still run one after the other.

The checks that start these paths read the same facts. `dangerous_triggers` and `untrusted_checkout` have no finding when
the conditions keep every stranger out, those of the needed jobs included, and v0 reported some of these. A review of a
fork's pull request gives the run no secret and a read-only token, like `pull_request`
([test](https://github.com/getplumber-examples/github-actions-miscellaneous-knowledge/tree/test/2026-12-31-review-events-from-a-fork)),
so a checkout on `pull_request_review` or `pull_request_review_comment` has no finding either. A condition that v1 can't evaluate, such as a
label, keeps the finding. A test on the author's role counts as keeping strangers out, as in v0, unless it also lets
contributors in.

Files can bring their code too. A `workflow_run` job that downloads the files of a pull request's run gets what the
fork put in them, and `untrusted_artifacts` reports it when a later step surely runs them. Go gives each command with
the folder it runs in, the script it starts and where it extracts files, and the policy compares these with the folder
of the download. A job that only reads or publishes the files has no finding, so it has no path.

A cache leads from one job to another. On GitHub, a run that a stranger starts can only read the caches of the default
branch, unless the job sets `cache-mode: write`, which `untrusted_cache_writes` finds. When their code runs in such a
job, the path goes on to the jobs that restore a cache and hold something. A restored cache can replace any file of the
runner, so v1 doesn't look at its key or its folders. It reads the `action.yml` of the setup actions to know whether they
restore a cache by default. The mode and the conditions of the job that calls a workflow count too. A reviewer of the
release isn't a barrier here: what they approve shows no change.

On GitLab, a merge request pipeline always has the code of the merge request. What makes it dangerous is a secret that
isn't protected, so the path starts from that finding. `gitlab.project.variables.protected` is on by default for that
reason, unlike in v0. It needs the Maintainer role: with a lower one it doesn't run, and there is no path.

Go evaluates each `if` of the GitLab rules as a stranger's merge request sees it: true, false, or not known. The policy
takes the first rule that decides. A `when: never` that isn't always true, because it depends on the changed files or on
a title, stops nobody. A variable of the settings counts when its environment scope matches the environment of the job.

GitLab adds `protected` or `non_protected` to the name of a cache, so a merge request can't change what a release
restores. Two things remove this: `unprotect: true` on the cache of the release job, which `unprotected_caches` finds,
and the project setting, which `separate_caches` finds. The path then goes from a job that a merge request starts to a
job that also runs outside merge requests, restores a cache with the same name and holds a secret, even a protected one.
v1 compares the names once the variables of the CI file are replaced. A name with `$CI_COMMIT_REF_SLUG` can match any
branch, because a stranger chooses the name of theirs. When a Maintainer starts the pipeline of a fork, GitLab gives it the protected caches
even with the default settings: v1 has no finding for that, so no path.

A dependency is code that somebody else controls: an action, a called workflow, an image, an included file, or a script
that a job downloads. It gets everything its job holds, so the path is short: who controls it, the line that runs it, and
what the job holds. What the letter depends on is who controls it today. A version that an advisory puts in CWE-506 is
malicious, so an E. Another advisory is a flaw that an attacker still has to use, so a D. A dependency that its owner can
change is an exposure, so a C. On a job with nothing to reach, none of them is a path.

A job that pins a commit of a malicious version is a D. The attack on tj-actions moved the tags, and a commit from before
it is safe, but the advisory only gives versions: v1 can't tell which one this is.

The repository's own organization isn't a third party: the same owner on GitHub's own hosts, such as `ghcr.io`,
`raw.githubusercontent.com` and `<owner>.github.io`, or the same top-level group on GitLab. An account with the same
name on Docker Hub is one, because nothing proves that it is the same organization. GitHub's own actions aren't third
parties, nor are GitLab's own components and images. This only applies to the C: a known flaw counts whoever wrote the
code.

When a variable names the host or the owner of a script, v1 doesn't know who controls it, so there is no path. When several
downloads share a line, only the ones that run count. Some scripts download on one line and run the file on another: v1
doesn't follow the file, so there is a path only when the script has a single address.

The categories of the advisories are a second query, for the advisories that were found. Asking for them with the
advisories made that query cost 51 points instead of 1, out of the 5,000 that a user has per hour.

A called workflow gets the secrets that the call passes, whether it uses them or not, so v1 reads the call and not the
called file. An included GitLab file can add a job to any environment, so it reaches every secret of the pipeline. An
action pinned to a commit can still download code that isn't. Some only do it when a tool is missing, such as `rustup`:
on a runner that GitHub hosts, the tool is there, so there is no path.

Two checks can find the same download of an action: one reports the line that uses the action, the other the line in the
action's source. Together they make one path. Its title names the address, or the action when it downloads from several.
Its first link is the line that uses the action, because that is the line a team can change.

On GitLab, v1 reads no advisory, so it finds exposures only. An include is one when `gitlab.ci.include.pinned` or
`forbidden_versions` finds it. A remote file with `integrity` isn't, because the pipeline fails when the file changes. A tag
is, even when the other project protects it: v1 can't read that setting, and the owner of the project can remove it.

A tool that mise installs is a dependency too, but its finding and its job come from two analyzers. So the paths are looked
for once every analyzer has run, with all the findings. The finding of the lockfile gives each tool with the folder and the
platforms it is for, and the forge gives the jobs that install it. `mise install`, `mise run` and `mise exec` install the
missing tools of their folder and of the folders above, or only the tools that the command names. The locked mode installs
nothing that the lockfile can't verify, so it gives no path: `--locked`, `MISE_LOCKED`, or the `locked` setting of the
config, unless the same file accepts entries without a checksum. A recent `jdx/mise-action` adds it when there is a lockfile,
but v1 can't tell from its version, so the path stays. A runner that v1 doesn't know counts as Linux. A config that needs
`MISE_ENV` gives no path, because nothing says that a job sets it.

mise is off by default, and a control that is off gives no path. So these exposures only count once `mise.enabled` is set. The
code of a stranger that `mise run` or `mise install` runs doesn't depend on it: that path starts from a finding of the forge.
