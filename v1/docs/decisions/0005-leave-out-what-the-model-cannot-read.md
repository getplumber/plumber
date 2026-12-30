# Leave out what the model can't read

A node whose shape the provider's schema doesn't allow is left out of the model. For jobs, steps, `uses` and images, it
is also recorded as a problem, which the analyzer logs as a warning. Parsing goes on, so one bad node doesn't hide the
findings of the rest of the file. On GitHub, a workflow file that GitHub refuses as a whole is left out the same way,
and `github.workflow.syntax.invalid_workflows` reports it: invalid YAML, a key that isn't a string or is defined twice
whatever its case, or a file, `jobs` or `name` of the wrong type. On GitLab, invalid YAML in the main CI file is an
error. An included file with invalid YAML is left out and recorded as a problem.

The models read YAML nodes instead of decoding into structs, because every finding needs a line.
`yamldoc` then has to apply YAML's own rules: aliases, nulls, and merge keys, where a mapping's own
key wins over a merged one and the first merged mapping wins over the next. It follows 16 nested
merges at most, so a mapping that merges itself ends. A merged key keeps the line of the mapping it
comes from.

A few nested aliases or GitLab `!reference` tags can write a list of millions of items. The GitLab model reads the
first 10,000 items of a keyword such as `script` and records a problem for the rest. A `parallel:matrix` over that limit
is left out whole, since half of it would hide a runner. The largest keyword of the reference repositories has 111.
Many jobs can share one such list, so a configuration also stops at 200,000 items in all: every job stays, and one
problem says that the lists after that aren't read.
