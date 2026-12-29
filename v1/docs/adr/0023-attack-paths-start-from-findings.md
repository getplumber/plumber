# Attack paths start from findings

An attack path needs a link: the step where an attacker's code or text gets into a job. A check already finds that
step, such as `workflow.run.script_injection` for a title pasted into a script. So an analyzer runs its checks first,
and looks for the paths that go through what they found. The path carries the code, file and line of the finding, so a
report can say which finding to fix to break it.

This keeps one decision in one place: what counts as a stranger's text is decided by the policy of the check. It also
means that a control turned off gives no path, so what isn't checked never changes the score. The other way,
looking for paths on their own, would decide the same thing twice, and could show a path with nothing to fix.

The policy of a check gives the fields it found as `refs`. They stay out of the report: a path needs them to know which
event carries the text.

Go gathers the facts, in `attack` beside each analyzer. On GitHub, it lists each job with the code it runs, its own
steps, those of its actions, and the jobs of a called workflow, with the secrets and the permissions they really get. It also
says which events a condition excludes, when the condition is false for a stranger. The policy decides, in
`policies/<analyzer>/attack/`: which event a stranger can start, what counts as a barrier, what is worth reaching, and the
letter. The letter is the same rule for every forge, in `policies/lib/attack/`.

A condition that only might stop a stranger is a doubt, and a doubt gives a D: a label, the name of the author, or an
earlier step whose name says that it checks access. A condition that says nothing about who starts the job, such as a
word in a comment, stops nobody.

A fact that isn't known adds nothing. Without `permissions:`, the token's rights depend on a setting that v1 doesn't
read, so they aren't a target. An environment is a doubt until its rules are read. A fork's `pull_request` run has no
secret and a read-only token, so it reaches nothing.
