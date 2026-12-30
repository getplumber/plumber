# Commands report their own errors

A command prints its own output, and `analyze` also logs the errors of its run, as golangci-lint's commands do. The root
command prints the help, and cobra's error and usage output is silenced. `main` is the only place that exits.

When `analyze` ends with a code other than 0, it returns an `exitcode.Error`, which carries an exit code and nothing to
print. `main` exits with that code silently. Any other error, such as a usage error or an invalid configuration, is
logged by the root command, and `main` exits 2. So every error has the same form, `ERR` and its message.

The codes are v0's, so a pipeline can tell a run below the minimum score (1) from a run that stopped (2) and from one
where a check or an import didn't run (3). Their names in `internal/exitcode` are those of the
[glossary](../glossary.md#a-run), except `BelowMinimum`, which the glossary calls Failed.
