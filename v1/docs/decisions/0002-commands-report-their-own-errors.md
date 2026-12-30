# Commands report their own errors

A command prints its output and logs its errors itself, as golangci-lint's commands do. The root
command prints nothing of its own, and cobra's error and usage output is silenced. `main` is the
only place that exits.

A command that has already logged what went wrong returns an `exitcode.Error`, which carries an exit
code and nothing to print. `main` exits with that code silently. Any other error, such as one of
cobra's usage errors, is printed by `main`, which exits 2.

The codes are v0's, so a pipeline can tell a run below the minimum score (1) from a run that stopped (2) and from one
where a check or an import didn't run (3). Their names in `internal/exitcode` are those of the
[glossary](../glossary.md#a-run).
