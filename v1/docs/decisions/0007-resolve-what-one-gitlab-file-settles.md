# Resolve what one GitLab file settles

The GitLab model expands anchors, merge keys, `extends` and `!reference`, because they can be resolved from the CI files
alone. A remote run reads the pipeline that GitLab resolves, with its includes, and an offline run follows
`include:local` ([ADR 0019](0019-gitlab-reads-the-resolved-pipeline.md)). Images are expanded with the YAML variables,
and on a remote run with the CI/CD variables too. What follows applies to the files once they are merged.

A job that extends or references a job that none of the files has is marked unresolved, since it probably comes from an
include that wasn't read. The image the files give it is still checked, but it doesn't get the default image, which the
missing job might replace.

The limits are GitLab's: 11 levels of `extends` and 10 nested `!reference` tags. A job reads a key from the nearest
mapping that has it: its own, then those of the jobs it extends, the last one listed first. `variables` and
`artifacts:reports` are merged over all of them.

GitLab parses YAML 1.1 and yaml.v3 parses YAML 1.2, so `inherit: default: no` is a boolean for GitLab
and a string for us. The model compares the plain scalars itself. A quoted `"false"` stays a string and
turns nothing off.
