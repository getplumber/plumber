# Resolve what one GitLab file settles

The GitLab model expands anchors, merge keys, `extends` and `!reference`, because they can be
resolved from `.gitlab-ci.yml` alone. It doesn't expand includes or CI/CD variables. Since step 10, a run reads the
pipeline GitLab resolves, includes and variables included, and offline it follows `include:local`
([ADR 0019](0019-gitlab-reads-the-resolved-pipeline.md)). What follows still applies to each file it reads.

A job that extends or references a job the file doesn't have is marked unresolved, since it probably
comes from an include. The image the file gives it is still checked, but it doesn't get the default
image, which the missing job might replace.

The limits are GitLab's: 11 levels of `extends` and 10 nested `!reference` tags. A job reads a key
from the nearest mapping that has it: its own, then those of the jobs it extends, the last one listed
first.

GitLab parses YAML 1.1 and yaml.v3 parses YAML 1.2, so `inherit: default: no` is a boolean for GitLab
and a string for us. The model compares the plain scalars itself. A quoted `"false"` stays a string and
turns nothing off.
