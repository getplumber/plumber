# Leave out what the model can't read

A node whose shape the provider's schema doesn't allow is left out of the model. For jobs, steps, `uses` and images, it
is also recorded as a problem, which the analyzer logs as a warning. Parsing goes on, so one bad node doesn't hide the
findings of the rest of the file. On GitHub, a workflow file that GitHub refuses as a whole is left out the same way,
and `github.workflow.syntax.invalid_workflows` reports it: invalid YAML, a key that isn't a string or is defined twice
whatever its case, or a file, `jobs` or `name` of the wrong type. On GitLab, invalid YAML in the main CI file is an
error. An included file with invalid YAML is left out and recorded as a problem.

The models read YAML nodes instead of decoding into structs, because every finding needs a line.
`yamldoc` then has to apply YAML's own rules: aliases, nulls, and merge keys, where a mapping's own
key wins over a merged one and the first merged mapping wins over the next. It reads each merged
mapping once, since a second read adds no key. A merged key keeps the line of the mapping it comes
from.

## Limits

A file of a few lines can repeat a value millions of times, and a pull request can write that file. So v1 counts what
is copied:

| What | Limit | Largest in the reference repositories |
|---|---|---|
| The aliases and component inputs of all the CI files of a run | 200,000 values, 10 MB of text | 35,214 values, 1.3 MB |
| What the matrices of the GitHub workflows copy, counted with their aliases | the same 200,000 values | under 1,000 values |
| The files and folders that the `include:local` lines with a wildcard are compared with, counted for each pattern | 10,000,000 names | not measured |
| One list of a GitLab job, such as `script` | 10,000 items | 111 items |
| What the jobs of a GitLab configuration read once `extends`, `!reference` and variables are followed | 500,000 values, 20 MB of text | 83,000 values, 1.1 MB |

A file over a limit isn't used at all. We first read the part under the limit, but half a file gives wrong findings: a
job whose `permissions` alias wasn't followed looked like a job without permissions. On GitHub, that workflow or action
is a failed read, and the others are checked. On GitLab, every job depends on the whole configuration, so the checks
that need the pipeline don't run. Both exit 3. The report names the file, and the line when the aliases of one file are
over alone.

A job whose name has more than 255 characters is left out as a problem: GitLab refuses it, and every finding would
repeat the name.

A large file that copies little can still be slow when each job reads again what all jobs share. So the GitLab model reads
a mapping, an `inherit: default` list and the origin of a job once. A run reads each folder and follows each wildcard of
`include:local` once.

`yamldoc.CheckAliases` runs when a file is decoded, so the code that reads the nodes needs no limit of its own. An alias
inside the value it repeats reads as null, with a warning: such a value has no end.
