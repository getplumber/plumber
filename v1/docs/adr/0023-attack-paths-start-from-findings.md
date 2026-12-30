# Attack paths start from findings

An attack path needs a link: the step where an attacker's code or text gets into a job. A check already finds that
step, such as `workflow.run.script_injection` for a title pasted into a script. So an analyzer runs its checks first,
and looks for the paths that go through what they found. The path carries the code, file and line of the finding, so a
report can say which finding to fix to break it.

This keeps one decision in one place: what counts as a stranger's text is decided by the policy of the check. It also
means that a control turned off gives no path, so what isn't checked never changes the score. The other way,
looking for paths on their own, would decide the same thing twice, and could show a path with nothing to fix.

The policy of a check gives the fields it found as `refs`. They stay out of the report: a path needs them to know which
event carries the text. It also gives the conditions that the text needs to reach the script, such as those of an earlier
step, because they protect the path too.

Go gathers the facts, in `attack` beside each analyzer. On GitHub, it lists each job with the code it runs, its own
steps, those of its actions, and the jobs of a called workflow, with the secrets and the permissions they really get. It also
says which events a condition excludes, when the condition is false for a stranger. The policy decides, in
`policies/<analyzer>/attack/`: which event a stranger can start, what counts as a barrier, what is worth reaching, and the
letter. The letter is the same rule for every forge, in `policies/lib/attack/`.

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
the workflows come from the provider. They are optional needs of the checks that start a path. An environment that isn't
read is a doubt, one without a reviewer stops nobody, and a disabled workflow starts nothing.

Since June 2026, `actions/checkout` refuses a fork's code in a `pull_request_target` or `workflow_run` run, unless the
step sets `allow-unsafe-pr-checkout`. GitHub moved the tags `v2` to `v7` to versions that refuse. The `action.yml` of
the version says so, since it has the input, and v1 already reads that file: there is no list of versions to keep. A
checkout that refuses gives no path, because it stops every stranger. The finding stays.

Downloading code isn't running it. Go reads the commands of each later step with a shell parser, and the policy looks
for one that runs the repository's files, such as a build, a test or a local action. A step it doesn't know is a doubt,
and so is a script that the parser can't read. A later checkout of the repository's own code in the same folder replaces
the stranger's, so the steps after it are safe.

The checks that start these paths read the same facts. `dangerous_triggers` and `untrusted_checkout` have no finding when
the conditions keep every stranger out, and v0 reported some of these. A condition that v1 can't evaluate, such as a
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
