# Compare images in canonical form

`debian`, `docker.io/debian` and `docker.io/library/debian` are the same image, so `exempt_images`
entries and image names are both brought to the longest form before they are compared. Docker Hub's
other hosts fold to `docker.io`, and `${VAR}` becomes `$VAR`. The first segment of a name is a registry
when it has a dot, a port or a variable, or is `localhost`. A pattern whose first segment is a glob
already covers several hosts, so it is matched as written.

`exempt_images` lifts both checks, the forbidden tag and the missing digest, and only for an image that
is on a forbidden tag.

The providers differ on an image with neither tag nor digest. On GitHub it counts as `latest`, which is
what Docker pulls. On GitLab it has no tag and raises no ISSUE-102, as in the old CLI.
