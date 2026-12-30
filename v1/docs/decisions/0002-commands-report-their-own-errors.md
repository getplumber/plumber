# Commands report their own errors

A command prints its output and logs its errors itself, as golangci-lint's commands do. The root
command prints nothing of its own, and cobra's error and usage output is silenced. `main` is the
only place that exits.

A command that has already logged what went wrong returns an `output.PlumberError`, which carries an
exit code and nothing to print. `main` exits with that code silently. Any other error, such as one of
cobra's usage errors, is printed by `main`, which exits 2.

The codes are v0's, so a pipeline can tell a run that found issues (1) from a run that failed (2).
v0's code 3 has no equivalent yet.
