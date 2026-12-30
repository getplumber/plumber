# Resolve images written with GitHub matrix values

`container: node:${{ matrix.version }}` is several images, and each one is checked. The model expands
the job's matrix with GitHub's rules:

- The combinations are the cartesian product of the lists, minus those an `exclude` entry matches.
- An `include` entry is merged into every combination whose original values it doesn't change. When
  there is none, it becomes a combination of its own.
- Names are compared without regard to case.
- A value is read as YAML reads it, so an unquoted `3.10` is the number `3.1`.

A reference stays unresolved, and the policy skips it, when part of it is only known at run time: the
matrix is an expression such as `fromJSON(...)`, a value isn't a plain scalar, or another expression is
left in the reference. Two limits apply. GitHub runs at most 256 jobs for a matrix, so a larger one is
not read. A reference that expands to more than 64 images is our own limit: it is left unresolved instead of
being listed as a combinatorial set.
