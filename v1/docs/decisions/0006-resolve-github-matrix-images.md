# Resolve images written with GitHub matrix values

`container: node:${{ matrix.version }}` is several images, and each one is checked. The model expands
the job's matrix with GitHub's rules:

- The combinations are the cartesian product of the lists, minus those an `exclude` entry matches.
- An `include` entry is merged into every combination whose original values it doesn't change. When there is none, it
  becomes a combination of its own.
- An `include` or `exclude` entry can write only a part of a value, such as `target: {os: windows}`. It matches when that
  part is equal, by the rules of GitHub's `==`: the case of a text doesn't count, and `"22"` equals `22`.
- An empty image means that the job runs without a container, so it isn't checked.
- The case of a key doesn't count, neither in `${{ matrix.<name> }}` nor in an `include` or `exclude` entry.
- A value inside another is read with dots or brackets: `${{ matrix.target.image }}` or `${{ matrix['target'].image }}`.
- A value is read as YAML reads it, so an unquoted `3.10` is the number `3.1`.

A reference stays unresolved, and the policy skips it, when part of it is only known at run time: the matrix is an
expression such as `fromJSON(...)`, a value isn't a plain scalar, or another expression is left in the reference. Two
limits on the number of jobs and images apply. GitHub runs at most 256 jobs for a matrix, so a larger one is not read.
The limit applies before `exclude` removes combinations, and again after `include` adds some. A reference that expands
to more than 64 images, or to a text of more than 1,024 characters, is left unresolved: these limits are ours. The
labels of `runs-on` are expanded the same way, up to 64 values for a job.

Each combination has a value for every list, so a matrix with hundreds of lists copies a lot. Those copies, and the
images they give, count against the limit on aliases
([ADR 0005](0005-leave-out-what-the-model-cannot-read.md#limits)), and a workflow over it isn't read.
